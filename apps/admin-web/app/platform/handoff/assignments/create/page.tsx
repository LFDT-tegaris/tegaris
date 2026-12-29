import { PlatformHandoffGrantMaker } from '../../../../../components/platform-handoff-grant-maker';

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ preparation?: string; principal?: string }>;
}) {
  const { preparation, principal } = await searchParams;
  return (
    <PlatformHandoffGrantMaker preparationId={preparation ?? ''} principalId={principal ?? ''} />
  );
}
