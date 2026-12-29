import { type NextRequest } from 'next/server';

import { handleExplorerProviderReturn } from '../../../../../../features/explorer-login/form-actions';
import { acceptExplorerInviteProviderReturn } from '../../../../../../features/explorer-login/invite-forward';
import { completeLocalOidc } from '../../local-oidc-runtime';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  return (
    (await acceptExplorerInviteProviderReturn(request)) ??
    (await handleExplorerProviderReturn(request)) ??
    completeLocalOidc(request)
  );
}
