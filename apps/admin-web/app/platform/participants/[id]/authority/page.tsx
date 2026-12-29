import { notFound } from 'next/navigation';
import { z } from 'zod';
import { PlatformAuthority } from '../../../../../components/platform-authority';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <>
      <PlatformAuthority id={id} />
    </>
  );
}
