import { createHash } from 'node:crypto';
import { z } from 'zod';
import { encodeEnvelopeScope, type EnvelopeScope } from '@openpc/security-kernel';

import { canonicalDefinitionJson } from '../../../../packages/security-kernel/src/business-transition/definition.js';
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

const definition = {
  name: 'pc.identity.participant-role-grant',
  version: 1,
  schemaId: 25005,
  purpose: 'pc.identity.participant-role-grant.v1',
  purposeCode: 1005,
  fields: [
    'participantId',
    'privacyDomainId',
    'principalId',
    'invitationId',
    'approvalRequestId',
    'candidateDigest',
    'rootId',
    'rootDigest',
    'roleId',
    'roleRevision',
    'envelopeId',
    'assignmentId',
    'participantEpoch',
    'principalEpoch',
    'scope',
  ],
} as const;
const definitionDigest = createHash('sha256').update(canonicalDefinitionJson(definition)).digest();
const context = {
  contentType: 'application/pc+cbor',
  schemaId: definition.schemaId,
  schemaVersion: definition.version,
  purposeCode: definition.purposeCode,
  signatureProfileVersion: 2,
  externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
};
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const epoch = z.string().regex(/^[1-9][0-9]*$/u);
export const participantRoleGrantSchema = z
  .strictObject({
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    principalId: z.uuidv7(),
    invitationId: z.uuidv7(),
    approvalRequestId: z.uuidv7(),
    candidateDigest: digest,
    rootId: z.uuidv7(),
    rootDigest: digest,
    roleId: z.uuidv7(),
    roleRevision: epoch,
    envelopeId: z.uuidv7(),
    assignmentId: z.uuidv7(),
    participantEpoch: epoch,
    principalEpoch: epoch,
    actionIntentIds: z.array(z.string()).min(1).max(256),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
  })
  .superRefine((value, ctx) => {
    if (
      value.validUntilMs <= value.validFromMs ||
      new Set(value.actionIntentIds).size !== value.actionIntentIds.length
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid Participant role grant' });
  });
export type ParticipantRoleGrant = z.infer<typeof participantRoleGrantSchema>;

export function encodeParticipantRoleGrant(input: ParticipantRoleGrant): Buffer {
  const value = participantRoleGrantSchema.parse(input);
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
      [1, value.participantId],
      [2, value.privacyDomainId],
      [3, value.principalId],
      [4, value.invitationId],
      [5, value.approvalRequestId],
      [6, value.candidateDigest],
      [7, value.rootId],
      [8, value.rootDigest],
      [9, value.roleId],
      [10, value.roleRevision],
      [11, value.envelopeId],
      [12, value.assignmentId],
      [13, value.participantEpoch],
      [14, value.principalEpoch],
      [15, encodeEnvelopeScope(scope)],
    ]),
  );
}
export function signParticipantRoleGrant(
  value: ParticipantRoleGrant,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  return signConsumerCose(context, privateKey, publicKey, encodeParticipantRoleGrant(value));
}
export function verifyParticipantRoleGrant(
  value: ParticipantRoleGrant,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return verifyConsumerCose(context, publicKey, encodeParticipantRoleGrant(value), signature);
  } catch {
    return false;
  }
}
