import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { ReaderAdmissionReview } from '../../../../components/reader-admission-review';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <ReaderAdmissionReview id={id} />
    </Gate>
  );
}
