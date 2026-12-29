import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../../../components/gate';
import { ReaderAdmissionMaker } from '../../../../../../components/reader-admission-maker';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <ReaderAdmissionMaker id={id} />
    </Gate>
  );
}
