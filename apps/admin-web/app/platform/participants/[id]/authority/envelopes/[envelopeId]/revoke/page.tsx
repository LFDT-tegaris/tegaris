import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformEnvelopeActionUnavailable } from '../../../../../../../../components/platform-envelope-action-unavailable';

export default async function Page({
  params,
}: {
  params: Promise<{ id: string; envelopeId: string }>;
}) {
  const { id, envelopeId } = await params;
  if (!z.uuid().safeParse(id).success || !z.uuid().safeParse(envelopeId).success) notFound();
  return (
    <PlatformEnvelopeActionUnavailable
      participantId={id}
      envelopeId={envelopeId}
      action="revocation"
    />
  );
}
