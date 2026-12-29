import { notFound } from 'next/navigation';
import { z } from 'zod';
import { RuntimeCeilingMaker } from '../../../../../components/runtime-ceiling-maker';

import { runtimeCeilingAllocation } from '../../../../../../../services/control-api/src/configuration/runtime-ceiling/contract';

export default async function Page({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { id } = await params;
  if (!z.uuidv7().safeParse(id).success) notFound();
  const { view, allocation, revision, binding, platform, privacy } = await searchParams;
  const selection = z
    .object({
      platformContextId: z.uuidv7(),
      targetPrivacyDomainId: z.uuidv7(),
      allocation: runtimeCeilingAllocation,
    })
    .safeParse({
      platformContextId: platform,
      targetPrivacyDomainId: privacy,
      allocation: { id: allocation, revision, binding },
    });
  if (allocation !== undefined && !selection.success) notFound();
  return (
    <RuntimeCeilingMaker
      participantId={id}
      reviewOnly={view === 'approval'}
      addition={selection.success ? selection.data : undefined}
    />
  );
}
