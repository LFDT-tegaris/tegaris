import type { PoolClient } from 'pg';
import { z } from 'zod';
/** Check the public recovery trust selection in the caller's scoped transaction.
 * This neither accesses private keys nor changes ordinary permissions. */
export async function selectIdentityEnvelopeRecoveryTrust(
  client: PoolClient,
  expected: { signerId: string; trustDigest: string; selectionAdmissionVersion: string },
) {
  const selected = await client.query<{ selection: unknown }>(
    'select openpc.select_identity_envelope_recovery_trust() as selection',
  );
  if (selected.rowCount !== 1) throw Error('Identity envelope trust selection unavailable');
  return z
    .strictObject({
      signerId: z.literal(expected.signerId),
      trustDigest: z.literal(expected.trustDigest),
      selectionAdmissionVersion: z.literal(expected.selectionAdmissionVersion),
      state: z.literal('SELECTED'),
    })
    .parse(selected.rows[0]?.selection);
}
