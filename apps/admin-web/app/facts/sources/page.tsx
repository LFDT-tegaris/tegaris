import { Gate } from '../../../components/gate';
import { FactSources } from '../../../components/fact-sources';
export default async function FactSourcesPage({
  searchParams,
}: {
  searchParams: Promise<{ view?: string }>;
}) {
  const params = await searchParams;
  return (
    <Gate>
      <FactSources view={params.view === 'projections' ? 'projections' : 'sources'} />
    </Gate>
  );
}
