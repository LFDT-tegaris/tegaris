import { Gate } from '../../../components/gate';
import { DeploymentMaker } from '../../../components/deployment-maker';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ kind?: string; targetRef?: string; expectedRevision?: string }>;
}) {
  const query = await searchParams;
  const kind =
    query.kind === 'policy-activation-recovery'
      ? 'policy-activation-recovery'
      : 'policy-activation-renewal';
  return (
    <Gate>
      <DeploymentMaker
        kind={kind}
        initialValues={{
          targetRef: query.targetRef ?? '',
          expectedRevision: query.expectedRevision ?? '',
        }}
      />
    </Gate>
  );
}
