import type { PoolClient } from 'pg';
import { localOperationId } from '../domain/local-operation-id.js';
import { walletBindingAddressSchema } from '../domain/wallet-binding.js';

export interface ScopedExplorerWalletOwner {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly principalId: string;
  readonly identitySubjectId: string;
  readonly chainId: string;
  readonly installationBinding: Buffer;
}

const requestLifetimeHours = 24;

// A binding is retained after its only transition, ACTIVE to REVOKED.
// Its revocation time ends the binding's lifetime. Requests made later are new.
export const pendingWalletRequest = `r.closed_at is null and r.expires_at > statement_timestamp()
  and not exists (
    select 1 from control.wallet_binding w
    where w.participant_id = r.participant_id and w.privacy_domain_id = r.privacy_domain_id
      and w.subject_id = r.principal_id and w.chain_id = r.chain_id and w.wallet_address = r.wallet_address
      and (w.state = 'ACTIVE' or w.updated_at >= r.created_at)
  )`;

export const scopedOwnerParameters = (owner: ScopedExplorerWalletOwner) => [
  owner.participantId,
  owner.privacyDomainId,
  owner.principalId,
  owner.identitySubjectId,
  owner.chainId,
];

const walletOwner = `w.participant_id = $1 and w.privacy_domain_id = $2 and w.subject_id = $3
 and m.identity_subject_id = $4 and w.chain_id = $5 and w.state = 'ACTIVE'`;

export async function readExplorerWalletBindings(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
) {
  const result = await client.query<{
    readonly binding_id: string;
    readonly address: string;
    readonly binding_epoch: string;
    readonly verified: boolean;
  }>(
    `select w.wallet_binding_id as binding_id, w.wallet_address as address,
       w.binding_epoch::text, exists (
         select 1 from control.explorer_wallet_verification v
         where v.participant_id = w.participant_id and v.privacy_domain_id = w.privacy_domain_id
           and v.principal_id = w.subject_id and v.identity_subject_id = m.identity_subject_id
           and v.chain_id = w.chain_id and v.wallet_address = w.wallet_address
           and v.wallet_binding_id = w.wallet_binding_id and v.binding_epoch = w.binding_epoch
           and v.invalidated_at is null
       ) as verified
     from control.wallet_binding w join control.participant_membership m
       on m.participant_id = w.participant_id and m.membership_id = w.subject_id
     where ${walletOwner} order by w.wallet_address`,
    scopedOwnerParameters(owner),
  );
  return result.rows;
}

/** Call inside the verified viewer's scoped transaction. Pending requests
 * never create a wallet binding and an expired request cannot block a retry.
 */
export async function requestExplorerWallet(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  address: string,
): Promise<string | undefined> {
  const walletAddress = walletBindingAddressSchema.parse(address);
  const scope = [...scopedOwnerParameters(owner), walletAddress, owner.installationBinding];
  const sameWallet = `r.participant_id = $1 and r.privacy_domain_id = $2 and r.principal_id = $3
       and r.identity_subject_id = $4 and r.chain_id = $5 and r.wallet_address = $6`;
  // Release the unique open-request slot only when the viewer requests this wallet again.
  await client.query(
    `update control.explorer_wallet_request r set closed_at = statement_timestamp()
     where ${sameWallet} and r.closed_at is null
       and (r.explorer_binding <> $7 or not (${pendingWalletRequest}))`,
    scope,
  );
  const inserted = await client.query<{ request_id: string }>(
    `insert into control.explorer_wallet_request
       (request_id, participant_id, privacy_domain_id, principal_id, identity_subject_id,
        chain_id, wallet_address, explorer_binding, created_at, expires_at)
     select $8,$1,$2,$3,$4,$5,$6,$7,statement_timestamp(),
            statement_timestamp() + make_interval(hours => $9)
     where not exists (
       select 1 from control.wallet_binding w
       where w.participant_id = $1 and w.privacy_domain_id = $2 and w.subject_id = $3
         and w.chain_id = $5 and w.wallet_address = $6 and w.state = 'ACTIVE'
     )
     on conflict (participant_id, privacy_domain_id, principal_id, chain_id, wallet_address)
       where closed_at is null do nothing
     returning request_id`,
    [...scope, localOperationId(), requestLifetimeHours],
  );
  if (inserted.rows[0]) return inserted.rows[0].request_id;
  // A fresh statement sees the winning request after a concurrent insert.
  const current = await client.query<{ request_id: string }>(
    `select r.request_id from control.explorer_wallet_request r
     where ${sameWallet} and r.explorer_binding = $7 and ${pendingWalletRequest}`,
    scope,
  );
  return current.rows[0]?.request_id;
}

export async function lockExplorerWalletBinding(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  bindingId: string,
) {
  const result = await client.query<{ address: string; binding_epoch: string }>(
    `select w.wallet_address as address, w.binding_epoch::text
     from control.wallet_binding w join control.participant_membership m
       on m.participant_id = w.participant_id and m.membership_id = w.subject_id
     where ${walletOwner} and w.wallet_binding_id = $6 for update of w`,
    [...scopedOwnerParameters(owner), bindingId],
  );
  const binding = result.rows[0];
  if (!binding) return undefined;
  // Read after obtaining the binding lock so a simultaneous verification
  // that committed while we waited is visible in this statement.
  const previous = await client.query(
    `select 1 from control.explorer_wallet_verification
     where participant_id = $1 and privacy_domain_id = $2
       and wallet_binding_id = $3 and binding_epoch = $4`,
    [owner.participantId, owner.privacyDomainId, bindingId, binding.binding_epoch],
  );
  return previous.rowCount === 0 ? binding : undefined;
}

export async function hasExplorerWalletRequest(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
): Promise<boolean> {
  const result = await client.query(
    `select 1 from control.explorer_wallet_request r
     where participant_id = $1 and privacy_domain_id = $2 and principal_id = $3
       and identity_subject_id = $4 and chain_id = $5 and explorer_binding = $6
       and ${pendingWalletRequest} limit 1`,
    [...scopedOwnerParameters(owner), owner.installationBinding],
  );
  return result.rowCount === 1;
}
