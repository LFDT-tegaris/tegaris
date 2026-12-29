import { Gate } from '../../../../components/gate';
import { WorkloadRenewalPolicyWorkflow } from '../../../../components/workload-renewal-policy-workflow';
export default function Page() {
  return (
    <Gate>
      <WorkloadRenewalPolicyWorkflow mode="review" />
    </Gate>
  );
}
