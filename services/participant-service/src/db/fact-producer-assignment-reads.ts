import type { PoolClient } from 'pg';

/** The enclosing assignment transaction already fences the Participant and
 * principal. Authentication is required independently again at Fact admission. */
export async function currentFactProducerSubject(
  client: PoolClient,
  participantId: string,
  principalId: string,
): Promise<boolean> {
  const result = await client.query<{ current: boolean }>(
    `select exists(select 1 from control.principal subject
      join control.credential credential on credential.participant_id=subject.participant_id
        and credential.principal_id=subject.principal_id
      where subject.participant_id=$1 and subject.principal_id=$2
        and subject.kind='WORKLOAD' and subject.state='ACTIVE'
        and credential.kind='WORKLOAD_MTLS' and credential.state='ACTIVE'
        and credential.valid_from<=clock_timestamp() and credential.valid_until>clock_timestamp()) as current`,
    [participantId, principalId],
  );
  return result.rows[0]?.current === true;
}
