import { GrantReviews } from '../../../../components/grant-reviews';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <GrantReviews id={id} />;
}
