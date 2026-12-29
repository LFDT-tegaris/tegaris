import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../components/gate';
import { WorkItemPage } from '../../../components/work-item-pages';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <Gate>
      <WorkItemPage id={id} />
    </Gate>
  );
}
