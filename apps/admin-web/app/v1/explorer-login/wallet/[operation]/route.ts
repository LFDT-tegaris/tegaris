import type { NextRequest } from 'next/server';
import { forwardExplorerWallet } from '../../../../../features/explorer-login/wallet-forward';

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ operation: string }> },
) {
  return forwardExplorerWallet(request, (await context.params).operation);
}
