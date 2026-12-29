import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../../components/gate';
import { InteractionRecord } from '../../../../../components/interaction-record';
import { interactionRecordKind } from '../../../../../lib/interaction';

export default async function Page({ params }: { params: Promise<{ kind: string; id: string }> }) {
  const { kind, id } = await params;
  const parsed = interactionRecordKind.safeParse(kind);
  if (!parsed.success || !z.uuid().safeParse(id).success) notFound();
  return (
    <Gate>
      <InteractionRecord kind={parsed.data} id={id} />
    </Gate>
  );
}
