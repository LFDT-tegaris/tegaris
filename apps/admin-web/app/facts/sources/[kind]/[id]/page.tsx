import { notFound } from 'next/navigation';
import { z } from 'zod';
import { Gate } from '../../../../../components/gate';
import { FactSourceRecord } from '../../../../../components/fact-source-record';
import { factSourceKind } from '../../../../../lib/fact-source-kind';

export default async function Page({ params }: { params: Promise<{ kind: string; id: string }> }) {
  const { kind, id } = await params;
  const parsed = factSourceKind.safeParse(kind);
  if (!parsed.success || !z.uuidv7().safeParse(id).success) notFound();
  return (
    <Gate>
      <FactSourceRecord kind={parsed.data} id={id} />
    </Gate>
  );
}
