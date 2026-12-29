import { AdministrationPolicy } from '../../../components/administration-policy';

export default async function Page({ searchParams }: { searchParams: Promise<{ tab?: string }> }) {
  const query = await searchParams;
  return <AdministrationPolicy tab={query.tab === 'approvals' ? 'approvals' : 'overview'} />;
}
