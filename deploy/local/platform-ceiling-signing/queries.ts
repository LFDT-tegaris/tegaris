import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { platformCeilingScope as scope } from './profile.js';
import type { readPlatformCaller } from './material.js';

/** Explicit deployment-owned service enrollment; never issues runtime authority. */
export async function ensurePlatformCaller(
  client: PoolClient,
  caller: ReturnType<typeof readPlatformCaller>,
) {
  await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
    'local-platform-ceiling-signer',
  ]);
  const current = await client.query(
    `select 1 from control.participant p join control.privacy_domain d using(participant_id)
     where p.participant_id=$1 and d.privacy_domain_id=$2 and p.state='ACTIVE' and d.state='ACTIVE'
     for share of p,d nowait`,
    [scope.participantId, scope.privacyDomainId],
  );
  if (current.rowCount !== 1) throw new Error('Active Platform signing scope unavailable');
  await client.query(
    `insert into control.principal(principal_id,participant_id,kind,display_label,state,authority_epoch)
     values($1,$2,'WORKLOAD','Local Platform ceiling receipt signer','ACTIVE',1) on conflict do nothing`,
    [scope.workloadId, scope.participantId],
  );
  await client.query(
    `insert into control.credential(credential_id,participant_id,principal_id,kind,issuer,subject,audience,
     public_key_digest,state,credential_epoch,valid_from,valid_until,public_key_spki_der,secret_fingerprint)
     values($1,$2,$3,'WORKLOAD_MTLS','urn:openpc:local-signing-provider-ca',$4,$5,$6,'ACTIVE',1,$7,$8,$9,$10)
     on conflict do nothing`,
    [
      scope.credentialId,
      scope.participantId,
      scope.workloadId,
      `urn:openpc:participant:${scope.participantId}:workload:${scope.workloadId}`,
      `urn:openpc:workload:${scope.workloadId}`,
      createHash('sha256').update(caller.publicKey).digest(),
      new Date(caller.certificate.validFrom),
      new Date(caller.certificate.validTo),
      caller.publicKey,
      caller.fingerprint,
    ],
  );
  const exact = await client.query(
    `select 1 from control.credential c join control.principal n using(participant_id,principal_id)
     where c.participant_id=$1 and c.credential_id=$2 and n.principal_id=$3
      and n.kind='WORKLOAD' and n.display_label='Local Platform ceiling receipt signer'
      and n.state='ACTIVE' and n.authority_epoch=1 and c.kind='WORKLOAD_MTLS'
      and c.issuer='urn:openpc:local-signing-provider-ca' and c.subject=$4 and c.audience=$5
      and c.state='ACTIVE' and c.credential_epoch=1 and c.valid_from=$6 and c.valid_until=$7
      and c.public_key_spki_der=$8 and c.secret_fingerprint=$9 and c.public_key_digest=$10
      and c.valid_from<=clock_timestamp() and c.valid_until>clock_timestamp() for share of c,n nowait`,
    [
      scope.participantId,
      scope.credentialId,
      scope.workloadId,
      `urn:openpc:participant:${scope.participantId}:workload:${scope.workloadId}`,
      `urn:openpc:workload:${scope.workloadId}`,
      new Date(caller.certificate.validFrom),
      new Date(caller.certificate.validTo),
      caller.publicKey,
      caller.fingerprint,
      createHash('sha256').update(caller.publicKey).digest(),
    ],
  );
  if (exact.rowCount !== 1) throw new Error('Existing Platform service identity differs');
}
