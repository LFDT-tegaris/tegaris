import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../../components/gate';
import { ContractReviews } from '../../../../components/contract-reviews';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <ContractReviews id={id} />
    </Gate>
  );
}
