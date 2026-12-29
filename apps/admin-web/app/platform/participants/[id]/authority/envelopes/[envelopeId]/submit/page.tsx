import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformEnvelopeSubmission } from '../../../../../../../../components/platform-envelope-submission';

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string; envelopeId: string }>;
  searchParams: Promise<{ after?: string }>;
}) {
  const { id, envelopeId } = await params;
  const { after } = await searchParams;
  if (
    !z.uuid().safeParse(id).success ||
    !z.uuid().safeParse(envelopeId).success ||
    (after && !z.uuid().safeParse(after).success)
  )
    notFound();
  return <PlatformEnvelopeSubmission participantId={id} envelopeId={envelopeId} after={after} />;
}
