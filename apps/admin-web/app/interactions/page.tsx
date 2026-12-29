import { Gate } from '../../components/gate';
import { InteractionLookup } from '../../components/interaction-lookup';

export default async function Page({ searchParams }: { searchParams: Promise<{ view?: string }> }) {
  const query = await searchParams;
  return (
    <Gate>
      <InteractionLookup view={query.view === 'records' ? 'records' : 'requests'} />
    </Gate>
  );
}
