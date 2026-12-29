import { z } from 'zod';
const uuid = z.uuid(),
  reason = z.string().trim().min(10).max(1024),
  revision = z.string().regex(/^(?:0|[1-9][0-9]*)$/),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/),
  common = { reason, checkerPrincipalId: uuid };
export const recoveryMakerInput = z.discriminatedUnion('mutation', [
  z.strictObject({
    mutation: z.literal('QUALIFY'),
    ...common,
    principalId: uuid,
    credentialId: uuid,
    credentialEpoch: revision,
  }),
  z.strictObject({ mutation: z.literal('REVOKE'), ...common, principalId: uuid }),
  z.strictObject({
    mutation: z.literal('BEGIN'),
    ...common,
    recoveryId: uuid.optional(),
    purposeDigest: digest.optional(),
    subjectId: uuid,
    recoveryPrincipalId: uuid,
    custodianPrincipalIds: z.tuple([uuid, uuid]),
  }),
  z.strictObject({
    mutation: z.enum(['CUSTODY', 'COMPLETE']),
    ...common,
    purposeDigest: digest.optional(),
    recoveryId: uuid,
  }),
  z.strictObject({
    mutation: z.literal('POST_REVIEW'),
    ...common,
    purposeDigest: digest.optional(),
    recoveryId: uuid,
    note: reason,
  }),
]);
export type RecoveryMakerInput = z.infer<typeof recoveryMakerInput>;
