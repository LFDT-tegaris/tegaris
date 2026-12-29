import { z } from 'zod';
import { notFound } from 'next/navigation';
import { Gate } from '../../../components/gate';
import { PrincipalMaker } from '../../../components/principal-maker';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ principal?: string }>;
}) {
  const { principal } = await searchParams;
  if (principal && !z.uuid().safeParse(principal).success) notFound();
  return (
    <Gate>
      <PrincipalMaker id={principal} />
    </Gate>
  );
}
