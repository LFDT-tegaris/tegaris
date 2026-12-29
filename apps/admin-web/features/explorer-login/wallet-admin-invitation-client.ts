import { explorerWalletAdminPath, explorerWalletInvitationReply } from './wallet-admin-contract';
import { WalletAdminRequestsError } from './wallet-admin-requests-client';

export async function changeWalletInvitation(
  bindingId: string,
  invitationId: string | undefined,
  signal: AbortSignal,
) {
  const response = await fetch(
    invitationId
      ? `${explorerWalletAdminPath.Invitations}/${invitationId}/cancel`
      : explorerWalletAdminPath.Invitations,
    {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(invitationId ? {} : { binding_id: bindingId }),
    },
  );
  signal.throwIfAborted();
  if (invitationId && response.status === 204) return undefined;
  if (!invitationId && response.status === 201)
    return explorerWalletInvitationReply.parse(await response.json());
  throw new WalletAdminRequestsError(
    response.status === 401 || response.status === 403,
    'Wallet invitation unavailable. Check the Explorer installation and your current verification.',
  );
}
