import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformEnvelopeActivation } from '../../../../../../../../components/platform-envelope-activation';

export default async function Page({
  params,
}: {
  params: Promise<{ id: string; envelopeId: string }>;
}) {
  const { id, envelopeId } = await params;
  if (!z.uuid().safeParse(id).success || !z.uuid().safeParse(envelopeId).success) notFound();
  return <PlatformEnvelopeActivation participantId={id} envelopeId={envelopeId} />;
}
