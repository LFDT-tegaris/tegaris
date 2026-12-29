import { notFound } from 'next/navigation';
import { Gate } from '../../../../../components/gate';
import { ContractMaker } from '../../../../../components/contract-maker';

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ method?: string | string[] }>;
}) {
  const { id } = await params;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(id))
    notFound();
  const query = await searchParams;
  const method = typeof query.method === 'string' && query.method.length <= 256 ? query.method : '';
  return (
    <Gate>
      <ContractMaker
        kind="contract-method"
        suggestedBinding={`urn:openpc:resource:${id}`}
        suggestedMethod={method}
      />
    </Gate>
  );
}
