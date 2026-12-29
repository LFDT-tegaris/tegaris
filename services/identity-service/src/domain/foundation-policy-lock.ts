import type { PoolClient } from 'pg';

/** The same installation-scoped fence protects governed writes and policy updates. */
export async function lockFoundationPolicyContext(
  client: PoolClient,
  platformContextId: string,
  mode: 'SHARED' | 'EXCLUSIVE',
): Promise<void> {
  const lock = mode === 'SHARED' ? 'pg_advisory_xact_lock_shared' : 'pg_advisory_xact_lock';
  await client.query(`select ${lock}(hashtextextended($1,0))`, [
    `openpc:foundation-policy:${platformContextId}`,
  ]);
}
