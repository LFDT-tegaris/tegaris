import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../components/gate';
import { WorkloadReviewDetail } from '../../../components/workload-review-detail';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <Gate>
      <WorkloadReviewDetail id={id} />
    </Gate>
  );
}
