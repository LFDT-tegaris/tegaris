import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { RoleReviews } from '../../../../components/role-reviews';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <>
      <Gate>
        <RoleReviews id={id} />
      </Gate>
    </>
  );
}
