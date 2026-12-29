import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../components/gate';
import { ModuleLifecycleMaker } from '../../../../components/module-lifecycle-maker';
export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ approvalId?: string }>;
}) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  const query = await searchParams;
  const approvalId = z.uuidv7().safeParse(query.approvalId).success ? query.approvalId : undefined;
  return (
    <Gate>
      <ModuleLifecycleMaker id={id} kind="module-install" approvalId={approvalId} />
    </Gate>
  );
}
