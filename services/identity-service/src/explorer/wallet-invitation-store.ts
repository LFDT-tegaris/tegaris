import type { PoolClient } from 'pg';
import { localOperationId } from '../domain/local-operation-id.js';
import { explorerFlowDigest, explorerFlowToken } from './flow-custody.js';
import {
  lockExplorerWalletBinding,
  scopedOwnerParameters,
  type ScopedExplorerWalletOwner,
} from './wallet-access-store.js';

const InvitationLifetimeHours = 24;
const invitationPath = '/explorer-wallet/accept';

/** The caller must authorize the administrator and check that the exact
 * participant Explorer installation is current in the owning transaction.
 */
export async function issueExplorerWalletInvitation(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  input: { bindingId: string; administratorPrincipalId: string; approvedBrowserOrigin: string },
) {
  const origin = new URL(input.approvedBrowserOrigin);
  if (origin.protocol !== 'https:' || origin.origin !== input.approvedBrowserOrigin)
    return undefined;
  const binding = await lockExplorerWalletBinding(client, owner, input.bindingId);
  if (!binding) return undefined;
  const parameters = [
    ...scopedOwnerParameters(owner),
    input.bindingId,
    binding.binding_epoch,
    binding.address,
  ];
  await client.query(
    `update control.explorer_wallet_invitation set cancelled_at = statement_timestamp()
     where participant_id = $1 and privacy_domain_id = $2 and principal_id = $3
       and identity_subject_id = $4 and chain_id = $5 and wallet_binding_id = $6
       and binding_epoch = $7 and wallet_address = $8
       and cancelled_at is null and consumed_at is null`,
    parameters,
  );
  const token = explorerFlowToken();
  const invitationId = localOperationId();
  const invitation = await client.query<{ expires_at: Date }>(
    `insert into control.explorer_wallet_invitation
       (participant_id, privacy_domain_id, principal_id, identity_subject_id, chain_id,
        wallet_binding_id, binding_epoch, wallet_address, invitation_id, token_digest,
        explorer_binding, issued_by, issued_at, expires_at)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,statement_timestamp(),
             statement_timestamp() + make_interval(hours => $13)) returning expires_at`,
    [
      ...parameters,
      invitationId,
      explorerFlowDigest(token),
      owner.installationBinding,
      input.administratorPrincipalId,
      InvitationLifetimeHours,
    ],
  );
  const expiry = invitation.rows[0]?.expires_at;
  if (!expiry) throw new Error('Explorer wallet invitation was not stored');
  const location = new URL(invitationPath, origin);
  location.hash = token;
  return {
    invitation_id: invitationId,
    invitation_url: location.href,
    expires_at: Math.floor(expiry.getTime() / 1000),
  };
}

export async function cancelExplorerWalletInvitation(
  client: PoolClient,
  scope: Pick<ScopedExplorerWalletOwner, 'participantId' | 'privacyDomainId'>,
  invitationId: string,
) {
  await client.query(
    `update control.explorer_wallet_invitation
       set cancelled_at = statement_timestamp()
     where participant_id = $1 and privacy_domain_id = $2 and invitation_id = $3
       and cancelled_at is null and consumed_at is null`,
    [scope.participantId, scope.privacyDomainId, invitationId],
  );
}

/** Look up an invitation only in a verified human's exact and active scope.
 * Identity resolves the invitee's candidate scopes from the provider login.
 * This query never gets its owner from the token or browser. */
export async function readExplorerWalletInvitationForInvitee(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  tokenDigest: Buffer,
) {
  const result = await client.query<{
    invitation_id: string;
    wallet_binding_id: string;
    binding_epoch: string;
    wallet_address: string;
    expires_at: Date;
  }>(
    `select i.invitation_id, i.wallet_binding_id, i.binding_epoch::text, i.wallet_address, i.expires_at
     from control.explorer_wallet_invitation i
     join control.wallet_binding w on w.wallet_binding_id = i.wallet_binding_id
       and w.participant_id = i.participant_id and w.privacy_domain_id = i.privacy_domain_id
       and w.subject_id = i.principal_id and w.binding_epoch = i.binding_epoch
       and w.chain_id = i.chain_id and w.wallet_address = i.wallet_address
     join control.participant_membership m on m.participant_id = i.participant_id
       and m.membership_id = i.principal_id and m.identity_subject_id = i.identity_subject_id
     where i.participant_id = $1 and i.privacy_domain_id = $2 and i.principal_id = $3
       and i.identity_subject_id = $4 and i.chain_id = $5
       and i.explorer_binding = $6 and i.token_digest = $7
       and i.cancelled_at is null and i.consumed_at is null
       and i.expires_at > statement_timestamp() and w.state = 'ACTIVE' limit 2`,
    [...scopedOwnerParameters(owner), owner.installationBinding, tokenDigest],
  );
  return result.rows.length === 1 ? result.rows[0] : undefined;
}
