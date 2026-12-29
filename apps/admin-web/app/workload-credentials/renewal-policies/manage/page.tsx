import { Gate } from '../../../../components/gate';
import { WorkloadRenewalPolicyWorkflow } from '../../../../components/workload-renewal-policy-workflow';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ policy?: string }>;
}) {
  const query = await searchParams;
  return (
    <Gate>
      <WorkloadRenewalPolicyWorkflow mode="maker" initialPolicyId={query.policy} />
    </Gate>
  );
}
