import type { NextRequest } from 'next/server';
import { forwardExplorerInvite } from '../../../../../../features/explorer-login/invite-forward';

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ operation: string }> },
) {
  return forwardExplorerInvite(request, (await context.params).operation);
}
