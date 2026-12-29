import { PlatformParticipantMaker } from '../../../../components/platform-participant-maker';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ participant?: string | string[]; digest?: string | string[] }>;
}) {
  const query = await searchParams;
  const selection =
    query.participant !== undefined || query.digest !== undefined
      ? {
          participantId: typeof query.participant === 'string' ? query.participant : '',
          candidateDigest: typeof query.digest === 'string' ? query.digest : '',
        }
      : undefined;
  return <PlatformParticipantMaker selection={selection} />;
}
