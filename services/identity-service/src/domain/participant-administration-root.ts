import { z } from 'zod';
import { encodeEnvelopeScope, type EnvelopeScope } from '@openpc/security-kernel';
import definition from '../../../../schemas/canonical/participant-administration-root-v2.json' with { type: 'json' };
import {
  participantAdministrationModel,
  participantSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';

import { signedDefinitionRegistration } from './signed-definition-registration.js';
import {
  encodeCbor,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import {
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';

const { digest: definitionDigest, context } = signedDefinitionRegistration(definition);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);

export const participantAdministrationRootSchema = z
  .strictObject({
    rootId: z.uuidv7(),
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    mandateId: z.uuidv7(),
    candidateDigest: digest,
    foundationPolicyDigest: digest,
    provisioningPolicyDigest: digest,
    administratorClass: z.literal(participantSuperAdminAuthority),
    administrationModel: z.literal(participantAdministrationModel),
    platformContextId: z.uuidv7(),
    platformAuthorityEpoch: z.string().regex(/^[1-9][0-9]*$/u),
    confirmationDigests: z.tuple([digest, digest]),
    actionIntentIds: z.array(z.string()).min(1).max(256),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
  })
  .superRefine((value, ctx) => {
    if (
      value.validUntilMs <= value.validFromMs ||
      value.confirmationDigests[0] === value.confirmationDigests[1] ||
      new Set(value.actionIntentIds).size !== value.actionIntentIds.length
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid Participant administration root' });
  });
export type ParticipantAdministrationRoot = z.infer<typeof participantAdministrationRootSchema>;

/** This is a grant ceiling; it does not create an assignment or runtime permission. */
export function encodeParticipantAdministrationRoot(input: ParticipantAdministrationRoot): Buffer {
  const value = participantAdministrationRootSchema.parse(input);
  const scope: EnvelopeScope = {
    administration: {
      participantIds: [value.participantId],
      privacyDomainIds: [value.privacyDomainId],
      resourceIds: [initialParticipantAdministrationScope(value.participantId)],
      dataClasses: [],
      targetProfileIds: [],
      riskClasses: [...initialParticipantAdministrationRiskClasses],
      actionIntentIds: [...value.actionIntentIds].sort(),
    },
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
  return encodeCbor(
    new Map<number, CborValue>([
      [0, definitionDigest],
      [1, value.rootId],
      [2, value.participantId],
      [3, value.privacyDomainId],
      [4, value.mandateId],
      [5, value.candidateDigest],
      [6, value.foundationPolicyDigest],
      [7, value.provisioningPolicyDigest],
      [8, value.platformContextId],
      [9, value.platformAuthorityEpoch],
      [10, value.confirmationDigests],
      [11, encodeEnvelopeScope(scope)],
      [12, value.administratorClass],
      [13, value.administrationModel],
    ]),
  );
}

export function signParticipantAdministrationRoot(
  value: ParticipantAdministrationRoot,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  return signConsumerCose(
    context,
    privateKey,
    publicKey,
    encodeParticipantAdministrationRoot(value),
  );
}

export function verifyParticipantAdministrationRoot(
  value: ParticipantAdministrationRoot,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return verifyConsumerCose(
      context,
      publicKey,
      encodeParticipantAdministrationRoot(value),
      signature,
    );
  } catch {
    return false;
  }
}
