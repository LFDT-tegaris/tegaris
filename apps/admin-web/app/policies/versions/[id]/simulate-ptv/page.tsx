import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../../components/gate';
import { PtvSimulation } from '../../../../../components/ptv-simulation';
import { WorkloadPtvSimulation } from '../../../../../components/workload-ptv-simulation';
export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ caller?: string; method?: string }>;
}) {
  const { id } = await params;
  const query = await searchParams;
  if (!z.uuidv7().safeParse(id).success) notFound();
  const initialRpc = query.method === 'eth_call' ? 'eth_call' : 'eth_sendRawTransaction';
  return (
    <Gate>
      {query.caller === 'workload' ? (
        <WorkloadPtvSimulation versionId={id} initialRpc={initialRpc} />
      ) : (
        <PtvSimulation versionId={id} initialRpc={initialRpc} />
      )}
    </Gate>
  );
}
