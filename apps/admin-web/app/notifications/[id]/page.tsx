import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../components/gate';
import { NotificationPage } from '../../../components/notification-pages';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <Gate>
      <NotificationPage kind="notification" id={id} />
    </Gate>
  );
}
