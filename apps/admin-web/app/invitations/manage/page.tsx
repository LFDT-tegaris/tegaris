import { Gate } from '../../../components/gate';
import { InvitationMaker } from '../../../components/invitation-maker';
import { z } from 'zod';
import { notFound } from 'next/navigation';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ invitation?: string }>;
}) {
  const { invitation } = await searchParams;
  if (invitation && !z.uuidv7().safeParse(invitation).success) notFound();
  return (
    <Gate>
      <InvitationMaker invitationId={invitation} />
    </Gate>
  );
}
