import { z } from 'zod';
import definition from '../../../../schemas/canonical/foundation-control-policy-v3.json' with { type: 'json' };
import {
  onboardingActions,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

import { signedDefinitionRegistration } from './signed-definition-registration.js';
import { evidenceKeyId } from '../../../../packages/security-kernel/src/business-transition/cose.js';
import { participantAdministrativeReadActions } from '../../../../packages/security-kernel/src/administrative-operations.js';
import {
  encodeCbor,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import { isCanonicalP256Spki } from './local-p256-key.js';

/** The foundation policy narrows grants; it never supplies a grant itself. */
export const foundationReadActions = [
  'ACT-IDENTITY_CREATE_SESSION-V1',
  'ACT-IDENTITY_DELETE_SESSION-V1',
  'ACT-IDENTITY_UPDATE_STEP_UP-V1',
  'ACT-PARTICIPANTS_READ_COLLECTION-V1',
  'ACT-PARTICIPANTS_READ_RESOURCE-V1',
  'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1',
  'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1',
  'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1',
  participantAdministrativeReadActions.operation,
] as const;

/** A shared action ID is insufficient: only these exact operations are in scope. */
export const foundationMutations = [
  [onboardingOperations.createParticipant, onboardingActions.createParticipant],
  [onboardingOperations.rotateInitialAdministrator, onboardingActions.updateParticipant],
  [onboardingOperations.revokeInitialAdministrator, onboardingActions.updateParticipant],
  [onboardingOperations.acceptInitialAdministrator, onboardingActions.activateParticipant],
  [onboardingOperations.createRole, onboardingActions.updateParticipant],
  [onboardingOperations.archiveRole, onboardingActions.updateParticipant],
  [onboardingOperations.createInvitation, onboardingActions.createMember],
  [onboardingOperations.resendInvitation, onboardingActions.updateParticipant],
  [onboardingOperations.revokeInvitation, onboardingActions.updateParticipant],
  [onboardingOperations.createAssignment, onboardingActions.createMember],
  [onboardingOperations.narrowAssignmentScope, onboardingActions.updateParticipant],
  [onboardingOperations.revokeAssignment, onboardingActions.updateParticipant],
  [onboardingOperations.removeMembership, onboardingActions.updateParticipant],
] as const;

/** Approval operations are checked together with the exact underlying mutation. */
export const foundationApprovalActions = [
  'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1',
  'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1',
  'ACT-POLICY_APPROVE_REQUEST-V1',
] as const;

const { digest: definitionDigest, context } = signedDefinitionRegistration(definition);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const actionId = z
  .string()
  .regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u)
  .max(160);
const operationId = z
  .string()
  .regex(/^[A-Z0-9]+-OP-[A-Z0-9-]+$/u)
  .max(160);
export const foundationPolicySchema = z
  .strictObject({
    installationId: z.uuidv7(),
    installationDigest: digest,
    platformContextId: z.uuidv7(),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
    readActions: z.array(actionId).max(256),
    mutations: z.array(z.tuple([operationId, actionId])).max(256),
    approvalActions: z.array(actionId).max(256),
    factRequirement: z.literal('NOT_REQUIRED'),
    signerKeyId: digest,
    provisioningPolicyDigest: digest,
    revision: z.number().int().positive().safe(),
    predecessorDigest: digest.nullable(),
  })
  .refine(
    (value) => (value.revision === 1) === (value.predecessorDigest === null),
    'Invalid foundation policy predecessor',
  )
  .refine((value) => value.validUntilMs > value.validFromMs, 'Invalid foundation policy validity')
  .refine(
    (value) =>
      new Set(value.readActions).size === value.readActions.length &&
      new Set(value.approvalActions).size === value.approvalActions.length &&
      new Set(value.mutations.map(([operation, action]) => `${operation}:${action}`)).size ===
        value.mutations.length,
    'Duplicate foundation policy rules',
  );
export type FoundationPolicy = z.infer<typeof foundationPolicySchema>;

/** Encode the stored rules so changes to code defaults cannot rewrite signed evidence. */
export function encodeFoundationPolicy(input: FoundationPolicy): Buffer {
  const policy = foundationPolicySchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [0, definitionDigest],
      [1, policy.installationId],
      [2, policy.installationDigest],
      [3, policy.platformContextId],
      [4, policy.validFromMs],
      [5, policy.validUntilMs],
      [6, policy.readActions],
      [7, policy.mutations.map(([operation, action]) => [operation, action])],
      [8, policy.approvalActions],
      [9, policy.factRequirement],
      [10, policy.signerKeyId],
      [11, policy.provisioningPolicyDigest],
      [12, policy.revision],
      [13, policy.predecessorDigest === null ? [] : [policy.predecessorDigest]],
    ]),
  );
}

export function signFoundationPolicy(
  policy: FoundationPolicy,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  if (!isCanonicalP256Spki(publicKey) || policy.signerKeyId !== evidenceKeyId(publicKey))
    throw new Error('Foundation policy key mismatch');
  return signConsumerCose(context, privateKey, publicKey, encodeFoundationPolicy(policy));
}

export function verifyFoundationPolicy(
  policy: FoundationPolicy,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return (
      isCanonicalP256Spki(publicKey) &&
      policy.signerKeyId === evidenceKeyId(publicKey) &&
      verifyConsumerCose(context, publicKey, encodeFoundationPolicy(policy), signature)
    );
  } catch {
    return false;
  }
}
