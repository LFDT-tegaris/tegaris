import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { ParticipantEnvelopeReviews } from '../../../../components/participant-envelope-decision';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <ParticipantEnvelopeReviews id={id} />
    </Gate>
  );
}
