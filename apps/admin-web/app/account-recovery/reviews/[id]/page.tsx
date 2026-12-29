import { Gate } from '../../../../components/gate';
import { RecoveryReviews } from '../../../../components/recovery-reviews';
export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ lane?: string }>;
}) {
  const { id } = await params;
  const { lane } = await searchParams;
  return (
    <Gate>
      <RecoveryReviews id={id} initialLane={lane === 'maker' ? 'maker' : 'checker'} />
    </Gate>
  );
}
