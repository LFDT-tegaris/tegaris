import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { Pool } from 'pg';

import { encodeInitialPlatformTrust } from '../../services/identity-service/src/domain/platform-initial-trust.js';
import {
  digest,
  prepareCeremony,
  prepareKeys,
  preparePlatformGrantKeys,
  prepareProvisioningPolicy,
  root,
} from './platform-initial-material.js';

async function prepareDatabase(ceremony: Awaited<ReturnType<typeof prepareCeremony>>) {
  const password = readFileSync(join(root, 'secrets/control_pg_password'), 'utf8').trim();
  const pool = new Pool({
    host: 'control-pg',
    port: 5432,
    database: 'openpc_control',
    user: 'openpc_control',
    password,
  });
  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query(
      "select pg_advisory_xact_lock(hashtextextended('openpc:initial-platform:local',0))",
    );
    const existing = await client.query<{
      semantic_digest: Buffer;
      semantic_cbor: Buffer;
      cose_sign1: Buffer;
      state: string;
      document: unknown;
      installation_id: string;
      participant_id: string;
      privacy_domain_id: string;
      platform_context_id: string;
      expires_at: Date;
    }>(
      "select semantic_digest,semantic_cbor,cose_sign1,state,document,installation_id,participant_id,privacy_domain_id,platform_context_id,expires_at from control.platform_initial_installation where environment_id='local' for update",
    );
    const payload = encodeInitialPlatformTrust(ceremony.trust);
    if (existing.rowCount) {
      if (
        !existing.rows[0]!.semantic_digest.equals(digest(payload)) ||
        !existing.rows[0]!.semantic_cbor.equals(payload) ||
        !existing.rows[0]!.cose_sign1.equals(ceremony.signature) ||
        !isDeepStrictEqual(existing.rows[0]!.document, ceremony.trust) ||
        existing.rows[0]!.installation_id !== ceremony.trust.installationId ||
        existing.rows[0]!.participant_id !== ceremony.trust.participantId ||
        existing.rows[0]!.privacy_domain_id !== ceremony.trust.privacyDomainId ||
        existing.rows[0]!.platform_context_id !== ceremony.trust.platformContextId ||
        existing.rows[0]!.expires_at.getTime() !== ceremony.trust.expiresAtMs ||
        existing.rows[0]!.state === 'CANCELLED' ||
        (existing.rows[0]!.state === 'PREPARING' && ceremony.trust.expiresAtMs <= Date.now())
      )
        throw new Error('A different initial Platform installation already exists');
      const operators = await client.query<{
        principal_id: string;
        kind: string;
        state: string;
        display_label: string;
      }>(
        `select o.principal_id,p.kind,p.state,p.display_label from control.platform_initial_operator o
         join control.principal p on p.participant_id=o.participant_id and p.principal_id=o.principal_id
         where o.installation_id=$1 and o.participant_id=$2`,
        [ceremony.trust.installationId, ceremony.trust.participantId],
      );
      if (
        operators.rowCount !== 2 ||
        ceremony.trust.operators.some(
          (actor) =>
            !operators.rows.some(
              (row) =>
                row.principal_id === actor.principalId &&
                row.kind === 'PLATFORM_OPERATOR' &&
                row.display_label === actor.displayName &&
                row.state === (existing.rows[0]!.state === 'ACTIVE' ? 'ACTIVE' : 'PROVISIONED'),
            ),
        )
      )
        throw new Error('Initial Platform operator records do not match the signed installation');
      await client.query('commit');
      return existing.rows[0]!.state as 'PREPARING' | 'ACTIVE';
    }
    if ((await client.query('select 1 from control.platform_context limit 1')).rowCount)
      throw new Error('A Platform authority already exists');
    if (ceremony.trust.expiresAtMs <= Date.now())
      throw new Error('Initial Platform ceremony expired');
    const trust = ceremony.trust;
    await client.query(
      "insert into control.participant(participant_id,display_name,state,authority_epoch,root_privacy_domain_id) values($1,'Platform installation','ACTIVE',1,$2)",
      [trust.participantId, trust.privacyDomainId],
    );
    await client.query(
      "insert into control.privacy_domain(privacy_domain_id,participant_id,domain_name,placement_profile,residency_profile,state) values($1,$2,'Platform installation','PARTICIPANT_LOCAL','local','ACTIVE')",
      [trust.privacyDomainId, trust.participantId],
    );
    for (const actor of trust.operators) {
      await client.query(
        "insert into control.principal(principal_id,participant_id,kind,display_label,state,authority_epoch) values($1,$2,'PLATFORM_OPERATOR',$3,'PROVISIONED',0)",
        [actor.principalId, trust.participantId, actor.displayName],
      );
    }
    await client.query(
      "insert into control.platform_initial_installation(installation_id,participant_id,privacy_domain_id,platform_context_id,environment_id,document,semantic_cbor,semantic_digest,cose_sign1,expires_at) values($1,$2,$3,$4,'local',$5,$6,$7,$8,$9)",
      [
        trust.installationId,
        trust.participantId,
        trust.privacyDomainId,
        trust.platformContextId,
        trust,
        payload,
        digest(payload),
        ceremony.signature,
        new Date(trust.expiresAtMs),
      ],
    );
    for (const actor of trust.operators) {
      await client.query(
        'insert into control.platform_initial_operator(installation_id,participant_id,principal_id) values($1,$2,$3)',
        [trust.installationId, trust.participantId, actor.principalId],
      );
    }
    await client.query('commit');
    return 'PREPARING' as const;
  } catch (error) {
    await client.query('rollback');
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

// Exposed only through the explicitly invoked local installation command.
const keys = prepareKeys();
try {
  const ceremony = await prepareCeremony(keys.privateKey, keys.publicKey);
  const state = await prepareDatabase(ceremony);
  prepareProvisioningPolicy(ceremony, state === 'PREPARING');
  const grantKeys = preparePlatformGrantKeys(state === 'PREPARING');
  grantKeys.privateKey.fill(0);
  process.stdout.write(`Platform installation ID ${ceremony.trust.installationId}\n`);
  console.log('Initial Platform ceremony prepared or verified; activation is separate.');
} finally {
  keys.privateKey.fill(0);
}
