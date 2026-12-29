import { Gate } from '../../../components/gate';
import { BackLink } from '../../../components/back-link';
import { ExplorerWalletRequests } from '../../../features/explorer-login/wallet-admin-requests';

export default function Page() {
  return (
    <Gate>
      <BackLink href="/wallet-bindings/create">Prepare wallet binding</BackLink>
      <ExplorerWalletRequests />
    </Gate>
  );
}
