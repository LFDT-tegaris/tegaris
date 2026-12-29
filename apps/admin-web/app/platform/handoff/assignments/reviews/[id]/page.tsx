import { PlatformHandoffGrantReview } from '../../../../../../components/platform-handoff-grant-review';

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ preparation?: string; principal?: string }>;
}) {
  const [{ id }, { preparation, principal }] = await Promise.all([params, searchParams]);
  return (
    <PlatformHandoffGrantReview
      approvalId={id}
      preparationId={preparation ?? ''}
      principalId={principal ?? ''}
    />
  );
}
