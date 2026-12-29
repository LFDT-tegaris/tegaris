import type { PoolClient } from 'pg';

export async function assertPublicationSessionCurrent(
  client: PoolClient,
  parameters: [string, string, string, string],
) {
  const result = await client.query(
    `select 1 from control.session where participant_id=$1 and privacy_domain_id=$2 and session_id=$3
  and principal_id=$4 and state='ACTIVE' and context_mode='PARTICIPANT' and idle_expires_at>clock_timestamp()
  and absolute_expires_at>clock_timestamp() and openpc.session_step_up_valid_until(participant_id,session_id,principal_id)>clock_timestamp()`,
    parameters,
  );
  if (result.rowCount !== 1) throw new Error('Runtime publication session proof unavailable');
}

export function readReusableHead(
  client: PoolClient,
  parameters: [string, string, string, Buffer, Buffer, string],
) {
  return client.query<{
    snapshot_id: string;
    manifest_digest: Buffer;
    expires_at_ns: string;
  }>(
    `select s.snapshot_id,s.manifest_digest,s.expires_at_ns::text
         from control.identity_runtime_snapshot_head h join control.identity_runtime_snapshot s
           on s.snapshot_id=h.snapshot_id and s.participant_id=h.participant_id and s.privacy_domain_id=h.privacy_domain_id
          and s.target_runtime_id=h.target_runtime_id
        where h.participant_id=$1 and h.privacy_domain_id=$2 and h.target_runtime_id=$3
          and s.source_state_digest=$4 and s.profile_digest=$5 and s.expires_at_ns>$6`,
    parameters,
  );
}

export function readPublicationClock(client: PoolClient, parameters: []) {
  return client.query<{ ns: string }>(
    `select (extract(epoch from clock_timestamp())*1000000000)::numeric(20,0)::text ns`,
    parameters,
  );
}

export function readActorSets(client: PoolClient, parameters: [string, string, string]) {
  return client.query<{ domain_code: number; set_id: string }>(
    `select domain_code,set_id from control.identity_runtime_authority_set
         where participant_id=$1 and privacy_domain_id=$2 and principal_id=$3 order by domain_code`,
    parameters,
  );
}

export function readPublishedTargets(client: PoolClient, parameters: [string, string]) {
  return client.query<{ target_runtime_id: string }>(
    `select target_runtime_id from control.identity_runtime_snapshot_head
         where participant_id=$1 and privacy_domain_id=$2 order by target_runtime_id limit 257`,
    parameters,
  );
}

export async function readScopedIdentityPublicationVersion(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  targetId: string,
) {
  const result = await client.query<{ digest: string; publishedAt: Date }>(
    `select encode(s.manifest_digest,'hex') digest,h.updated_at as "publishedAt"
      from control.identity_runtime_snapshot_head h join control.identity_runtime_snapshot s
        using (participant_id,privacy_domain_id,target_runtime_id,snapshot_id)
      where h.participant_id=$1 and h.privacy_domain_id=$2 and h.target_runtime_id=$3`,
    [participantId, privacyDomainId, targetId],
  );
  return result.rows.length === 1 ? result.rows[0] : undefined;
}
