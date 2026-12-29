import type { PoolClient } from 'pg';
import { pendingWalletRequest, type ScopedExplorerWalletOwner } from './wallet-access-store.js';

const maximumPageSize = 20;
type AdminWalletScope = Pick<
  ScopedExplorerWalletOwner,
  'participantId' | 'privacyDomainId' | 'chainId' | 'installationBinding'
>;

const scopeParameters = (scope: AdminWalletScope) => [
  scope.participantId,
  scope.privacyDomainId,
  scope.chainId,
  scope.installationBinding,
];

const currentRequest = `r.participant_id = $1 and r.privacy_domain_id = $2
 and r.chain_id = $3 and r.explorer_binding = $4`;
const pending = 'pending';

type RequestRow = {
  request_id: string;
  principal_id: string;
  chain_id: string;
  address: string;
  expires_at: Date;
};

/** Use in the current participant administrator's authorized wallet scope.
 * An approved wallet stops appearing even if an older request was retained.
 */
export async function readExplorerWalletRequests(
  client: PoolClient,
  scope: AdminWalletScope,
  input: { limit: number; beforeId?: string },
) {
  if (!Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > maximumPageSize) {
    throw new Error('Invalid Explorer wallet request page size');
  }
  const result = await client.query<RequestRow>(
    `select r.request_id, r.principal_id, r.chain_id::text, r.wallet_address as address, r.expires_at
     from control.explorer_wallet_request r
     where ${currentRequest} and ${pendingWalletRequest}
       and ($5::uuid is null or r.request_id < $5)
     order by r.request_id desc limit $6`,
    [...scopeParameters(scope), input.beforeId ?? null, input.limit + 1],
  );
  const items = result.rows.slice(0, input.limit).map((row) => ({
    ...row,
    status: pending,
    expires_at: Math.floor(row.expires_at.getTime() / 1000),
  }));
  return {
    items,
    nextRequestId: result.rows.length > input.limit ? items.at(-1)?.request_id : undefined,
  };
}

export const WalletRequestDismissal = {
  Dismissed: 'dismissed',
  NotFound: 'not_found',
  AlreadyCompleted: 'already_completed',
} as const;

export async function dismissExplorerWalletRequest(
  client: PoolClient,
  scope: AdminWalletScope,
  requestId: string,
) {
  const state = await client.query<{ pending: boolean }>(
    `select ${pendingWalletRequest} as pending
     from control.explorer_wallet_request r where ${currentRequest} and r.request_id = $5
     for update of r`,
    [...scopeParameters(scope), requestId],
  );
  const request = state.rows[0];
  if (!request) return WalletRequestDismissal.NotFound;
  if (!request.pending) return WalletRequestDismissal.AlreadyCompleted;
  await client.query(
    `update control.explorer_wallet_request r set closed_at = statement_timestamp()
     where ${currentRequest} and r.request_id = $5`,
    [...scopeParameters(scope), requestId],
  );
  return WalletRequestDismissal.Dismissed;
}
