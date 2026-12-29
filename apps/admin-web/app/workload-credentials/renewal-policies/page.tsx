import { Gate } from '../../../components/gate';
import { WorkloadRenewalPolicyLookup } from '../../../components/workload-renewal-policy-lookup';
export default function Page() {
  return (
    <Gate>
      <WorkloadRenewalPolicyLookup />
    </Gate>
  );
}
