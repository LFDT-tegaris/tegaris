import { z } from 'zod';
import { encodeEnvelopeScope, type EnvelopeScope } from '@openpc/security-kernel';
import definition from '../../../../schemas/canonical/initial-participant-authority-v2.json' with { type: 'json' };
import {
  participantAdministrationModel,
  participantSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';
import {
  decodeCbor,
  encodeCbor,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import { signedDefinitionRegistration } from './signed-definition-registration.js';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';

const { digest: definitionDigest, context } = signedDefinitionRegistration(definition);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const initialParticipantAuthoritySchema = z
  .strictObject({
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    principalId: z.uuid(),
    mandateId: z.uuid(),
    candidateDigest: digest,
    provisioningPolicyDigest: digest,
    administratorClass: z.literal(participantSuperAdminAuthority),
    administrationModel: z.literal(participantAdministrationModel),
    envelopeId: z.uuid(),
    assignmentId: z.uuid(),
    roleId: z.uuid(),
    platformContextId: z.uuid(),
    platformAuthorityEpoch: z.string().regex(/^[1-9][0-9]*$/u),
    participantEpoch: z.string().regex(/^[1-9][0-9]*$/u),
    principalEpoch: z.string().regex(/^[1-9][0-9]*$/u),
    actionIntentIds: z
      .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
      .min(1)
      .max(256),
    resourceScope: z.string(),
    confirmationDigests: z.tuple([digest, digest]),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
  })
  .superRefine((value, ctx) => {
    if (
      value.resourceScope !== initialParticipantAdministrationScope(value.participantId) ||
      value.validUntilMs <= value.validFromMs ||
      new Set(value.actionIntentIds).size !== value.actionIntentIds.length ||
      value.confirmationDigests[0] === value.confirmationDigests[1]
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid initial Participant authority' });
  });
export type InitialParticipantAuthority = z.infer<typeof initialParticipantAuthoritySchema>;

export function initialAdministratorConfirmationDigest(value: {
  invitationId: string;
  membershipId: string;
  credentialId: string;
  challengeId: string;
  intentDigest: string;
  challenge: string;
  assertion: string;
}): string {
  return canonicalAuthorizationDigest({
    purpose: 'pc.local.initial-administrator-confirmation.v1',
    ...value,
  });
}

/** Ordering is part of the existing signed administration scope. */
export const initialParticipantAdministrationRiskClasses = ['HIGH', 'LOW', 'STANDARD'] as const;

export function initialParticipantAdministrationScope(participantId: string): string {
  return `urn:openpc:participant:${participantId}:administration`;
}

function authorityScope(value: InitialParticipantAuthority): Buffer {
  const common = {
    participantIds: [value.participantId],
    privacyDomainIds: [value.privacyDomainId],
    resourceIds: [value.resourceScope],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: [...initialParticipantAdministrationRiskClasses],
  };
  const scope: EnvelopeScope = {
    administration: { ...common, actionIntentIds: [...value.actionIntentIds].sort() },
    runtime: {
      participantIds: [],
      privacyDomainIds: [],
      resourceIds: [],
      dataClasses: [],
      targetProfileIds: [],
      riskClasses: [],
      capabilityIds: [],
    },
    validFromNs: (BigInt(value.validFromMs) * 1_000_000n).toString(),
    validUntilNs: (BigInt(value.validUntilMs) * 1_000_000n).toString(),
    makerCheckerRequired: true,
    stepUpRequired: true,
    onwardDelegationDepth: 0,
  };
  return encodeEnvelopeScope(scope);
}

/** Canonical authority, independent of the confirmation evidence that authorizes issuance. */
export function encodeInitialParticipantAuthority(input: InitialParticipantAuthority): Buffer {
  const value = initialParticipantAuthoritySchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [0, definitionDigest],
      [1, value.participantId],
      [2, value.privacyDomainId],
      [3, value.principalId],
      [4, value.mandateId],
      [5, value.candidateDigest],
      [6, value.provisioningPolicyDigest],
      [7, value.envelopeId],
      [8, value.assignmentId],
      [9, value.roleId],
      [10, value.actionIntentIds],
      [11, value.resourceScope],
      [12, value.confirmationDigests],
      [13, value.validFromMs],
      [14, value.validUntilMs],
      [15, authorityScope(value)],
      [16, value.platformContextId],
      [17, value.platformAuthorityEpoch],
      [18, value.participantEpoch],
      [19, value.principalEpoch],
      [20, value.administratorClass],
      [21, value.administrationModel],
    ]),
  );
}

export function decodeInitialParticipantAuthority(payload: Buffer): InitialParticipantAuthority {
  const map = decodeCbor(payload);
  if (
    !(map instanceof Map) ||
    map.size !== 22 ||
    !Buffer.isBuffer(map.get(0)) ||
    !map.get(0).equals(definitionDigest)
  )
    throw new Error('Invalid initial Participant authority');
  const number = (index: number) => {
    const value = map.get(index);
    if (typeof value !== 'bigint' || value > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error('Invalid authority time');
    return Number(value);
  };
  const value = initialParticipantAuthoritySchema.parse({
    participantId: map.get(1),
    privacyDomainId: map.get(2),
    principalId: map.get(3),
    mandateId: map.get(4),
    candidateDigest: map.get(5),
    provisioningPolicyDigest: map.get(6),
    administratorClass: map.get(20),
    administrationModel: map.get(21),
    envelopeId: map.get(7),
    assignmentId: map.get(8),
    roleId: map.get(9),
    actionIntentIds: map.get(10),
    resourceScope: map.get(11),
    confirmationDigests: map.get(12),
    validFromMs: number(13),
    validUntilMs: number(14),
    platformContextId: map.get(16),
    platformAuthorityEpoch: map.get(17),
    participantEpoch: map.get(18),
    principalEpoch: map.get(19),
  });
  if (!encodeInitialParticipantAuthority(value).equals(payload))
    throw new Error('Noncanonical initial Participant authority');
  return value;
}

export function signInitialParticipantAuthority(
  privateKey: Buffer,
  publicKey: Buffer,
  payload: Buffer,
): Buffer {
  decodeInitialParticipantAuthority(payload);
  return signConsumerCose(context, privateKey, publicKey, payload);
}

export function verifyInitialParticipantAuthority(
  publicKey: Buffer,
  payload: Buffer,
  signature: Buffer,
): boolean {
  try {
    decodeInitialParticipantAuthority(payload);
    return verifyConsumerCose(context, publicKey, payload, signature);
  } catch {
    return false;
  }
}
