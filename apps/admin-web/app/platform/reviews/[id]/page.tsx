import { PlatformBootstrapReview } from '../../../../components/platform-bootstrap-review';

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ participant?: string | string[]; digest?: string | string[] }>;
}) {
  const { id } = await params;
  const query = await searchParams;
  return (
    <PlatformBootstrapReview
      approvalId={id}
      participantId={typeof query.participant === 'string' ? query.participant : ''}
      candidateDigest={typeof query.digest === 'string' ? query.digest : ''}
    />
  );
}
