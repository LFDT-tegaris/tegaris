import type { PoolClient } from 'pg';

/** Current pinned proof, credential and parent bounds, under the caller's scope. */
export async function readSessionStepUpExpiry(
  client: PoolClient,
  participantId: string,
  sessionId: string,
  principalId: string,
): Promise<Date | undefined> {
  const result = await client.query<{ valid_until: Date | null }>(
    'select openpc.session_step_up_valid_until($1,$2,$3) as valid_until',
    [participantId, sessionId, principalId],
  );
  return result.rows[0]?.valid_until ?? undefined;
}
