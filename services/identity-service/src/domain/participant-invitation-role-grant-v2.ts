import { z } from 'zod';
import { participantRoleOperationsMatchActions } from '@openpc/security-kernel';
import definition from '../../../../schemas/canonical/participant-invitation-role-grant-v2.json' with { type: 'json' };
import {
  decodeCbor,
  encodeCbor,
  MAX_UINT64,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import { signedDefinitionRegistration } from './signed-definition-registration.js';
import {
  encodeParticipantRoleGrant,
  participantRoleGrantSchema,
} from './participant-role-grant.js';

const { digest, context } = signedDefinitionRegistration(definition);

/** An invitation grant signs its exact role operations and the original approval candidate. */
export const participantInvitationRoleGrantV2Schema = participantRoleGrantSchema
  .safeExtend({ permissionOperationIds: z.array(z.string()).min(1).max(256) })
  .superRefine((value, ctx) => {
    if (!participantRoleOperationsMatchActions(value.permissionOperationIds, value.actionIntentIds))
      ctx.addIssue({ code: 'custom', message: 'Invalid scoped invitation role operations' });
    if (
      [value.roleRevision, value.participantEpoch, value.principalEpoch].some(
        (value) => !/^[1-9][0-9]{0,19}$/u.test(value) || BigInt(value) > MAX_UINT64,
      )
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid scoped invitation authority epoch' });
    if (
      Number.isSafeInteger(value.validUntilMs) &&
      BigInt(value.validUntilMs) > MAX_UINT64 / 1_000_000n
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid scoped invitation authority validity' });
  });

export type ParticipantInvitationRoleGrantV2 = z.infer<
  typeof participantInvitationRoleGrantV2Schema
>;

export function encodeParticipantInvitationRoleGrantV2(
  input: ParticipantInvitationRoleGrantV2,
): Buffer {
  const { permissionOperationIds, ...legacyFields } =
    participantInvitationRoleGrantV2Schema.parse(input);
  const previous = decodeCbor(encodeParticipantRoleGrant(legacyFields));
  if (!(previous instanceof Map)) throw new Error('Invalid invitation grant projection');
  const map = new Map<number, CborValue>([
    [1, definition.purpose],
    [2, definition.schemaId],
    [3, definition.schemaVersion],
    [4, digest],
  ]);
  for (let key = 1; key <= 15; key += 1) {
    const field = previous.get(key);
    if (field === undefined) throw new Error('Incomplete invitation grant projection');
    map.set(
      key + 4,
      key === 6 || key === 8
        ? Buffer.from(String(field).slice(7), 'hex')
        : key === 10 || key === 13 || key === 14
          ? BigInt(String(field))
          : field,
    );
  }
  map.set(20, [...permissionOperationIds].sort());
  return encodeCbor(map);
}

export function signParticipantInvitationRoleGrantV2(
  value: ParticipantInvitationRoleGrantV2,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  return signConsumerCose(
    context,
    privateKey,
    publicKey,
    encodeParticipantInvitationRoleGrantV2(value),
  );
}

export function verifyParticipantInvitationRoleGrantV2(
  value: ParticipantInvitationRoleGrantV2,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return verifyConsumerCose(
      context,
      publicKey,
      encodeParticipantInvitationRoleGrantV2(value),
      signature,
    );
  } catch {
    return false;
  }
}
