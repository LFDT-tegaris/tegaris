import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { TargetOperationDetail } from '../../../../components/target-operation-detail';
export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ kind?: string }>;
}) {
  const { id } = await params;
  const { kind } = await searchParams;
  if (!z.uuidv7().safeParse(id).success || (kind !== 'discovery' && kind !== 'activation'))
    notFound();
  return (
    <>
      <Gate>
        <TargetOperationDetail id={id} kind={kind} />
      </Gate>
    </>
  );
}
