import { connection } from 'next/server';
import { BackLink } from '../../../components/back-link';
import { Gate } from '../../../components/gate';
import { WalletBindingMaker } from '../../../components/wallet-binding-maker';
import { isExplorerUiConfigured } from '../../../features/explorer-login/private-identity';

export default async function Page() {
  await connection();
  return (
    <Gate>
      {isExplorerUiConfigured() && (
        <BackLink href="/wallet-bindings/explorer-requests">Explorer wallet requests</BackLink>
      )}
      <WalletBindingMaker />
    </Gate>
  );
}
