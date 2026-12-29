import { notFound } from 'next/navigation';
import { Gate } from '../../../components/gate';
import { ContractDetail } from '../../../components/contract-detail';
export default async function ContractPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id)) notFound();
  return (
    <>
      <Gate>
        <ContractDetail id={`urn:openpc:resource:${id}`} />
      </Gate>
    </>
  );
}
