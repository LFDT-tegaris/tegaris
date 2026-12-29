import type { NextRequest } from 'next/server';
import { explorerWalletAdminAction } from '../../../../../features/explorer-login/wallet-admin-contract';
import { mutateExplorerWallet } from '../local-explorer-wallet-admin';

export async function POST(request: NextRequest) {
  return mutateExplorerWallet(request, explorerWalletAdminAction.Issue);
}
