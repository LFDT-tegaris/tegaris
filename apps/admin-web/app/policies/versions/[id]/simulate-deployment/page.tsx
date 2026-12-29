import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../../components/gate';
import { DeploymentSimulation } from '../../../../../components/deployment-simulation';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <DeploymentSimulation versionId={id} />
    </Gate>
  );
}
