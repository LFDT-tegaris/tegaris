import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../components/gate';
import { WorkloadCredentialDetail } from '../../../components/workload-credential-detail';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <>
      <Gate>
        <WorkloadCredentialDetail id={id} />
      </Gate>
    </>
  );
}
