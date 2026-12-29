import { notFound } from 'next/navigation';
import { PlatformAuthority } from '../../../../components/platform-authority';
import { z } from 'zod';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  return (
    <>
      <PlatformAuthority id={id} />
    </>
  );
}
