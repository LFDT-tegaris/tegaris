import { z } from 'zod';
import { Gate } from '../../../components/gate';
import { InteractionMaker } from '../../../components/interaction-maker';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ view?: string; grant?: string; analysis?: string; revision?: string }>;
}) {
  const query = await searchParams;
  const prefill = z
    .object({ grant: z.uuidv7(), revision: z.string().regex(/^[1-9][0-9]{0,19}$/u) })
    .safeParse(query);
  const analysis = z
    .object({
      analysis: z.uuidv7(),
      revision: z.literal('1'),
    })
    .safeParse(query);
  return (
    <Gate>
      <InteractionMaker
        constructorMode={query.view === 'constructor'}
        grantPrefill={prefill.success ? prefill.data : undefined}
        analysisPrefill={!prefill.success && analysis.success ? analysis.data : undefined}
      />
    </Gate>
  );
}
