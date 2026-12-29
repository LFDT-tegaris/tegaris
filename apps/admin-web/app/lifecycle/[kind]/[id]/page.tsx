import { notFound } from 'next/navigation';
import { Gate } from '../../../../components/gate';
import { LifecycleDetail } from '../../../../components/lifecycle-detail';
import { isLifecycleKind } from '../../../../lib/lifecycle';
export default async function Page({ params }: { params: Promise<{ kind: string; id: string }> }) {
  const { kind, id } = await params;
  if (
    !isLifecycleKind(kind) ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)
  )
    notFound();
  return (
    <>
      <Gate>
        <LifecycleDetail kind={kind} id={id} />
      </Gate>
    </>
  );
}
