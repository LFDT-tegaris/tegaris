import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../components/gate';
import { InvitationDetail } from '../../../components/invitation-detail';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <InvitationDetail id={id} />
    </Gate>
  );
}
