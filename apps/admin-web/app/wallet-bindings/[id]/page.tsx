import { notFound } from 'next/navigation';
import { connection } from 'next/server';
import { z } from 'zod';
import { Gate } from '../../../components/gate';
import { WalletBindingDetail } from '../../../components/wallet-binding-detail';
import { isExplorerUiConfigured } from '../../../features/explorer-login/private-identity';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  await connection();
  return (
    <>
      <Gate>
        <WalletBindingDetail id={id} explorerConfigured={isExplorerUiConfigured()} />
      </Gate>
    </>
  );
}
