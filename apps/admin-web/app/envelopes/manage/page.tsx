import { z } from 'zod';
import { Gate } from '../../../components/gate';
import { ParticipantEnvelopeMaker } from '../../../components/participant-envelope-maker';
import { notFound } from 'next/navigation';

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ envelope?: string; action?: string }>;
}) {
  const { envelope, action } = await searchParams;
  if (
    (envelope && !z.uuid().safeParse(envelope).success) ||
    (action && action !== 'submit' && action !== 'activate') ||
    Boolean(envelope) !== Boolean(action)
  )
    notFound();
  return (
    <Gate>
      <ParticipantEnvelopeMaker
        envelopeId={envelope}
        action={action as 'submit' | 'activate' | undefined}
      />
    </Gate>
  );
}
