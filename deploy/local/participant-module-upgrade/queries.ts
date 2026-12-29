import type { PoolClient } from 'pg';
import type { BusinessSigningTrust } from '../../../packages/security-kernel/src/business-transition/signing-trust.js';
import {
  ensureReceiptProfile,
  readReceiptSelection,
  insertReceiptTrust,
} from '../receipt-signing/queries.js';
import { moduleUpgradeProfile } from './profile.js';

export async function lockSigningScope(
  client: PoolClient,
  participant: string,
  privacy: string,
  credential: string,
) {
  // Serializes this explicit local installation; no existing trust is rewritten.
  await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
    `module-upgrade-signer:${participant}:${privacy}`,
  ]);
  const result = await client.query<{ epoch: string; publicKey: Buffer; fingerprint: Buffer }>(
    `select c.credential_epoch::text as epoch,c.public_key_spki_der as "publicKey",c.secret_fingerprint as fingerprint
     from control.credential c join control.principal n using(participant_id,principal_id)
     join control.participant p using(participant_id)
     join control.privacy_domain d on d.participant_id=p.participant_id and d.privacy_domain_id=$2
     where c.participant_id=$1 and c.credential_id=$3 and c.kind='WORKLOAD_MTLS' and c.state='ACTIVE'
      and n.kind='WORKLOAD' and n.state='ACTIVE' and p.state='ACTIVE' and d.state='ACTIVE'
      and c.valid_from<=clock_timestamp() and c.valid_until>clock_timestamp() for share of c,n,p,d nowait`,
    [participant, privacy, credential],
  );
  if (result.rowCount !== 1 || !result.rows[0])
    throw new Error('Current module signer transport is unavailable');
  return result.rows[0];
}
export function ensureUpgradeProfile(client: PoolClient) {
  return ensureReceiptProfile(client, moduleUpgradeProfile());
}
export function readSelection(client: PoolClient, participant: string, privacy: string) {
  return readReceiptSelection(client, participant, privacy, moduleUpgradeProfile());
}
export function insertUpgradeTrust(client: PoolClient, trust: BusinessSigningTrust) {
  return insertReceiptTrust(client, trust, moduleUpgradeProfile());
}
