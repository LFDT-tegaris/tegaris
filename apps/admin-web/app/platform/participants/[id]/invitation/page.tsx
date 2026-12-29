import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformParticipantInvitation } from '../../../../../components/platform-participant-invitation';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return <PlatformParticipantInvitation id={id} />;
}
