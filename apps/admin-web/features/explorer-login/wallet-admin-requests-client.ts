import { explorerWalletAdminPath, explorerWalletRequestPage } from './wallet-admin-contract';

export class WalletAdminRequestsError extends Error {
  constructor(
    readonly lostAccess: boolean,
    message: string,
  ) {
    super(message);
  }
}

const lostAccess = (status: number) => status === 401 || status === 403;

export async function readWalletAdminRequests(cursor: string | undefined, signal: AbortSignal) {
  const parameters = cursor ? `?${new URLSearchParams({ cursor })}` : '';
  const result = await fetch(`${explorerWalletAdminPath.Requests}${parameters}`, {
    signal,
    cache: 'no-store',
  });
  if (!result.ok)
    throw new WalletAdminRequestsError(
      lostAccess(result.status),
      'Explorer wallet requests are unavailable.',
    );
  return explorerWalletRequestPage.parse(await result.json());
}

export async function dismissWalletAdminRequest(requestId: string, signal: AbortSignal) {
  const result = await fetch(`${explorerWalletAdminPath.Requests}/${requestId}/dismiss`, {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
    signal,
  });
  if (result.status === 409) throw Error('This request has already been resolved.');
  if (result.status !== 204)
    throw new WalletAdminRequestsError(
      lostAccess(result.status),
      'The request could not be dismissed. Check your current verification.',
    );
}
