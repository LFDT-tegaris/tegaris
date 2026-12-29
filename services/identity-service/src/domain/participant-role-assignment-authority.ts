import { createHash } from 'node:crypto';
import { z } from 'zod';
import participantRoleAssignmentDefinition from '../../../../schemas/canonical/participant-role-assignment-authority-v1.json' with { type: 'json' };
import schemaIdentityRegistry from '../../../../schemas/json/schema-identity-registry.json' with { type: 'json' };
import { encodeEnvelopeScope, type EnvelopeScope } from '@openpc/security-kernel';
import { canonicalDefinitionJson } from '../../../../packages/security-kernel/src/business-transition/definition.js';
import {
  encodeCbor,
  MAX_UINT64,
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

/** The role assignment candidate binds the digest of these exact authority bytes. */
export const participantRoleAssignmentAuthorityDefinition = participantRoleAssignmentDefinition;

const definition = participantRoleAssignmentAuthorityDefinition;
const definitionDigest = createHash('sha256').update(canonicalDefinitionJson(definition)).digest();
const registrations = schemaIdentityRegistry.entries.filter(
  (entry) =>
    entry.schemaId === definition.schemaId && entry.schemaVersion === definition.schemaVersion,
);
const registration = registrations[0];
// The registry pins the definition digest; changing a published definition
// requires a new admitted version, not silently changing existing signatures.
if (
  registrations.length !== 1 ||
  !registration ||
  registration.typeName !== definition.typeName ||
  registration.ownerLane !== definition.ownerLane ||
  registration.purpose !== definition.purpose ||
  schemaIdentityRegistry.entries.some(
    (entry) =>
      entry.schemaId === definition.schemaId &&
      (entry.typeName !== definition.typeName || entry.purpose !== definition.purpose),
  ) ||
  !('purposeCode' in registration) ||
  registration.purposeCode !== definition.purposeCode ||
  !('schemaDigest' in registration) ||
  registration.schemaDigest !== `sha256:${definitionDigest.toString('hex')}`
)
  throw new Error('Participant role assignment schema registration mismatch');
const coseContext = {
  contentType: 'application/pc+cbor',
  schemaId: definition.schemaId,
  schemaVersion: Number(definition.schemaVersion.split('.')[0]),
  purposeCode: definition.purposeCode,
  signatureProfileVersion: 2,
  externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
};
const canonicalId = z.uuidv7().refine((value) => value === value.toLowerCase());
const epochPattern = /^[1-9][0-9]{0,19}$/u;
const epoch = z
  .string()
  .regex(epochPattern)
  .refine((value) => epochPattern.test(value) && BigInt(value) <= MAX_UINT64);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const maxMilliseconds = MAX_UINT64 / 1_000_000n;

export const participantRoleAssignmentAuthoritySchema = z
  .strictObject({
    participantId: canonicalId,
    privacyDomainId: canonicalId,
    principalId: canonicalId,
    rootId: canonicalId,
    rootDigest: digest,
    roleId: canonicalId,
    roleRevision: epoch,
    envelopeId: canonicalId,
    assignmentId: canonicalId,
    participantEpoch: epoch,
    principalEpoch: epoch,
    actionIntentIds: z
      .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
      .min(1)
      .max(256),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
  })
  .superRefine((value, ctx) => {
    if (
      value.validUntilMs <= value.validFromMs ||
      (Number.isSafeInteger(value.validUntilMs) && BigInt(value.validUntilMs) > maxMilliseconds) ||
      new Set(value.actionIntentIds).size !== value.actionIntentIds.length
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid Participant role assignment authority' });
  });
export type ParticipantRoleAssignmentAuthority = z.infer<
  typeof participantRoleAssignmentAuthoritySchema
>;

export function encodeParticipantRoleAssignmentAuthority(
  input: ParticipantRoleAssignmentAuthority,
): Buffer {
  const value = participantRoleAssignmentAuthoritySchema.parse(input);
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
      [1, definition.purpose],
      [2, definition.schemaId],
      [3, definition.schemaVersion],
      [4, definitionDigest],
      [5, value.participantId],
      [6, value.privacyDomainId],
      [7, value.principalId],
      [8, value.rootId],
      [9, Buffer.from(value.rootDigest.slice(7), 'hex')],
      [10, value.roleId],
      [11, BigInt(value.roleRevision)],
      [12, value.envelopeId],
      [13, value.assignmentId],
      [14, BigInt(value.participantEpoch)],
      [15, BigInt(value.principalEpoch)],
      [16, encodeEnvelopeScope(scope)],
    ]),
  );
}

export function signParticipantRoleAssignmentAuthority(
  value: ParticipantRoleAssignmentAuthority,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  return signConsumerCose(
    coseContext,
    privateKey,
    publicKey,
    encodeParticipantRoleAssignmentAuthority(value),
  );
}

export function verifyParticipantRoleAssignmentAuthority(
  value: ParticipantRoleAssignmentAuthority,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return verifyConsumerCose(
      coseContext,
      publicKey,
      encodeParticipantRoleAssignmentAuthority(value),
      signature,
    );
  } catch {
    return false;
  }
}
