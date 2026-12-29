import { z } from 'zod';
import { participantRoleOperationsMatchActions } from '@openpc/security-kernel';
import definition from '../../../../schemas/canonical/participant-role-assignment-authority-v2.json' with { type: 'json' };
import {
  decodeCbor,
  encodeCbor,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import { signedDefinitionRegistration } from './signed-definition-registration.js';
import {
  encodeParticipantRoleAssignmentAuthority,
  participantRoleAssignmentAuthoritySchema,
} from './participant-role-assignment-authority.js';

const { digest, context } = signedDefinitionRegistration(definition);

/** V2 retains the V1 scope and additionally signs the exact selected operations. */
export const participantRoleAssignmentAuthorityV2Schema = participantRoleAssignmentAuthoritySchema
  .safeExtend({
    permissionOperationIds: z.array(z.string()).min(1).max(256),
  })
  .superRefine((value, ctx) => {
    if (!participantRoleOperationsMatchActions(value.permissionOperationIds, value.actionIntentIds))
      ctx.addIssue({ code: 'custom', message: 'Invalid scoped role operations' });
  });

export type ParticipantRoleAssignmentAuthorityV2 = z.infer<
  typeof participantRoleAssignmentAuthorityV2Schema
>;

export function encodeParticipantRoleAssignmentAuthorityV2(
  input: ParticipantRoleAssignmentAuthorityV2,
): Buffer {
  const { permissionOperationIds, ...scope } =
    participantRoleAssignmentAuthorityV2Schema.parse(input);
  const map = decodeCbor(encodeParticipantRoleAssignmentAuthority(scope));
  if (!(map instanceof Map)) throw new Error('Invalid role authority projection');
  map.set(1, definition.purpose);
  map.set(2, definition.schemaId);
  map.set(3, definition.schemaVersion);
  map.set(4, digest);
  map.set(17, [...permissionOperationIds].sort());
  return encodeCbor(map as Map<number, CborValue>);
}

export function signParticipantRoleAssignmentAuthorityV2(
  value: ParticipantRoleAssignmentAuthorityV2,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  return signConsumerCose(
    context,
    privateKey,
    publicKey,
    encodeParticipantRoleAssignmentAuthorityV2(value),
  );
}

export function verifyParticipantRoleAssignmentAuthorityV2(
  value: ParticipantRoleAssignmentAuthorityV2,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return verifyConsumerCose(
      context,
      publicKey,
      encodeParticipantRoleAssignmentAuthorityV2(value),
      signature,
    );
  } catch {
    return false;
  }
}
