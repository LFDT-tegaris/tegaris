import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../../components/gate';
import { DirectoryReviews } from '../../../../components/directory-reviews';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <Gate>
      <DirectoryReviews id={id} />
    </Gate>
  );
}
