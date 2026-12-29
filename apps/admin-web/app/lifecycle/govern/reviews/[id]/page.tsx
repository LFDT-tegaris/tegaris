import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../../../components/gate';
import { DeploymentReviews } from '../../../../../components/deployment-reviews';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <DeploymentReviews id={id} family="activation" />
    </Gate>
  );
}
