import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { TransactionReviewDetail } from '../../../../components/transaction-review-detail';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <>
      <Gate>
        <TransactionReviewDetail id={id} family="provider" />
      </Gate>
    </>
  );
}
