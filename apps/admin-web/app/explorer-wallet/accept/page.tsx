import type { Metadata } from 'next';
import { cookies } from 'next/headers';
import { explorerInviteWalletCookie } from '../../../features/explorer-login/invite-contract';
import { ExplorerInvitePanel } from '../../../features/explorer-login/invite-panel';

export const metadata: Metadata = { referrer: 'no-referrer', title: 'Verify your Explorer wallet' };

export default async function AcceptExplorerWalletInvite() {
  const mayVerify = (await cookies()).has(explorerInviteWalletCookie);
  return <ExplorerInvitePanel mayVerify={mayVerify} />;
}
