import type { PoolClient } from 'pg';

export function writePublicationHead(
  client: PoolClient,
  parameters: [string, string, string, string],
) {
  return client.query(
    `insert into control.identity_runtime_snapshot_head (participant_id,privacy_domain_id,target_runtime_id,snapshot_id)
         values ($1,$2,$3,$4) on conflict (participant_id,privacy_domain_id,target_runtime_id)
         do update set snapshot_id=excluded.snapshot_id,updated_at=clock_timestamp()`,
    parameters,
  );
}

export function insertPublicationContent(
  client: PoolClient,
  parameters: [
    string,
    string,
    string,
    Buffer,
    'SHARD' | 'ROLE_ASSIGNMENTS' | 'PARTICIPANT_ENVELOPES',
    number,
    Buffer,
  ],
) {
  return client.query(
    `insert into control.identity_runtime_snapshot_content
             (participant_id,privacy_domain_id,snapshot_id,content_digest,content_kind,ordinal,payload)
           values ($1,$2,$3,$4,$5,$6,$7)`,
    parameters,
  );
}

export function insertPublication(
  client: PoolClient,
  parameters: [
    string,
    string,
    string,
    string,
    Buffer,
    Buffer,
    Buffer,
    Buffer,
    Buffer,
    Buffer,
    Buffer,
    string,
    string,
    number,
    number,
    Buffer,
  ],
) {
  return client.query(
    `insert into control.identity_runtime_snapshot
          (snapshot_id,participant_id,privacy_domain_id,target_runtime_id,source_state_digest,manifest_digest,
           manifest_payload,manifest_cose,profile_payload,profile_cose,profile_digest,issued_at_ns,expires_at_ns,actor_count,shard_count,profile_registry_digest)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
    parameters,
  );
}

export function ensureActorSets(
  client: PoolClient,
  parameters: [string, string, string, number[]],
) {
  return client.query<{ domain_code: number; set_id: string }>(
    `insert into control.identity_runtime_authority_set
           (participant_id,privacy_domain_id,principal_id,domain_code)
         select $1,$2,$3,domain from unnest($4::smallint[]) domain
         on conflict (participant_id,privacy_domain_id,principal_id,domain_code) do nothing`,
    parameters,
  );
}

export function advanceScopeVersion(
  client: PoolClient,
  parameters: [string, number, Buffer, Buffer, Buffer],
) {
  return client.query<{ version: string; scope_cbor: Buffer }>(
    `insert into control.identity_runtime_authority_scope
         (participant_id,domain_code,scope_digest,scope_cbor,source_state_digest,version)
       values ($1,$2,$3,$4,$5,1)
       on conflict (participant_id,domain_code,scope_digest) do update
         set source_state_digest=excluded.source_state_digest,
             version=case when identity_runtime_authority_scope.source_state_digest=excluded.source_state_digest
               then identity_runtime_authority_scope.version else identity_runtime_authority_scope.version+1 end,
             updated_at=clock_timestamp()
       returning version::text,scope_cbor`,
    parameters,
  );
}

export function insertPublicationProfile(
  client: PoolClient,
  parameters: [string, string, string, Buffer, Buffer, Buffer],
) {
  return client.query(
    `insert into control.identity_runtime_snapshot_profile
 (participant_id,privacy_domain_id,snapshot_id,profile_digest,profile_payload,profile_cose) values ($1,$2,$3,$4,$5,$6)`,
    parameters,
  );
}
