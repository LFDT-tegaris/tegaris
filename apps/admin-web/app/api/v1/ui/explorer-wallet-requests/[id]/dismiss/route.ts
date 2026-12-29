import type { NextRequest } from 'next/server';
import { explorerWalletAdminAction } from '../../../../../../../features/explorer-login/wallet-admin-contract';
import { mutateExplorerWallet } from '../../../local-explorer-wallet-admin';

export async function POST(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  return mutateExplorerWallet(
    request,
    explorerWalletAdminAction.Dismiss,
    (await context.params).id,
  );
}
