import {
  explorerInviteOperation as operation,
  explorerInvitePath,
  inviteStatusReply,
} from './invite-contract';
import { walletChallengeReply, walletVerifyReply } from './wallet-contract';

export class ExplorerInviteDenied extends Error {}

async function inviteRequest(path: string, body: Record<string, unknown>, signal?: AbortSignal) {
  const response = await fetch(path, {
    method: 'POST',
    mode: 'cors',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) {
    if (response.status === 401 || response.status === 403)
      throw new ExplorerInviteDenied('This wallet invitation is unavailable.');
    if (response.status === 409)
      throw Error('The challenge expired or changed. Try verifying again.');
    if (response.status === 503) throw Error('Wallet setup is temporarily unavailable.');
    throw Error('This wallet invitation is unavailable.');
  }
  return response;
}

export async function startWalletInvitation(token: string, signal: AbortSignal) {
  const response = await inviteRequest(explorerInvitePath, { token }, signal);
  const location = response.headers.get('Location');
  if (!location) throw Error('Wallet sign-in is temporarily unavailable.');
  return location;
}

export async function readWalletInvitation(signal: AbortSignal) {
  const response = await inviteRequest(`${explorerInvitePath}/${operation.Status}`, {}, signal);
  return inviteStatusReply.parse(await response.json());
}

export async function challengeWalletInvitation(csrf_token: string, signal: AbortSignal) {
  const response = await inviteRequest(
    `${explorerInvitePath}/${operation.Challenge}`,
    { csrf_token },
    signal,
  );
  return walletChallengeReply.parse(await response.json());
}

export async function verifyWalletInvitation(
  input: { csrf_token: string; challenge_id: string; signature: string },
  signal: AbortSignal,
) {
  signal.throwIfAborted();
  const response = await inviteRequest(`${explorerInvitePath}/${operation.Verify}`, input, signal);
  return walletVerifyReply.parse(await response.json());
}
