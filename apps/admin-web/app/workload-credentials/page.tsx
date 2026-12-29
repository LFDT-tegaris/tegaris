import { Gate } from '../../components/gate';
import { WorkloadLookup } from '../../components/workload-lookup';
export default function Page() {
  return (
    <Gate>
      <WorkloadLookup />
    </Gate>
  );
}
