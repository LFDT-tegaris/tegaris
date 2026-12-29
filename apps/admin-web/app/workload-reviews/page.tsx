import { Gate } from '../../components/gate';
import { WorkloadReviews } from '../../components/workload-reviews';
export default function Page() {
  return (
    <>
      <Gate>
        <WorkloadReviews />
      </Gate>
    </>
  );
}
