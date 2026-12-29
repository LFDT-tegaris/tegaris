import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { PrincipalRoles } from '../../../../components/principal-roles';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <>
      <Gate>
        <PrincipalRoles id={id} />
      </Gate>
    </>
  );
}
