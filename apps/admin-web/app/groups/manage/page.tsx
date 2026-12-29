import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../components/gate';
import { GroupMaker } from '../../../components/group-maker';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ group?: string | string[] }>;
}) {
  const { group } = await searchParams;
  if (group !== undefined && (typeof group !== 'string' || !z.uuid().safeParse(group).success))
    notFound();
  return (
    <Gate>
      <GroupMaker groupId={typeof group === 'string' ? group : undefined} />
    </Gate>
  );
}
