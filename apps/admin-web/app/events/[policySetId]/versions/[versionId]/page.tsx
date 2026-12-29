import { notFound } from 'next/navigation';
import { Gate } from '../../../../../components/gate';
import { EventVersion } from '../../../../../components/event-version';
export default async function Page({
  params,
}: {
  params: Promise<{ policySetId: string; versionId: string }>;
}) {
  const { policySetId, versionId } = await params;
  const valid = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  if (!valid.test(policySetId) || !valid.test(versionId)) notFound();
  return (
    <>
      <Gate>
        <EventVersion setId={policySetId} versionId={versionId} />
      </Gate>
    </>
  );
}
