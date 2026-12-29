import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformEnvelopeMaker } from '../../../../../../components/platform-envelope-maker';
export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ preparation?: string | string[]; principal?: string | string[] }>;
}) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const query = await searchParams;
  const handoff =
    query.preparation !== undefined || query.principal !== undefined
      ? z
          .object({ preparationApprovalId: z.uuidv7(), principalId: z.uuidv7() })
          .safeParse({ preparationApprovalId: query.preparation, principalId: query.principal })
      : undefined;
  if (handoff && !handoff.success) notFound();
  return <PlatformEnvelopeMaker participantId={id} handoff={handoff?.data} />;
}
