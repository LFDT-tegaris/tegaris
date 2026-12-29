import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformEnvelopeProposalLookup } from '../../../../../../components/platform-envelope-proposal-lookup';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return <PlatformEnvelopeProposalLookup participantId={id} />;
}
