import type { NextRequest } from 'next/server';
import { startExplorerInvite } from '../../../../../features/explorer-login/invite-forward';

export async function POST(request: NextRequest) {
  return startExplorerInvite(request);
}
