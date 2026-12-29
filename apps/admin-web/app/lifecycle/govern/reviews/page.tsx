import { Gate } from '../../../../components/gate';
import { DeploymentReviews } from '../../../../components/deployment-reviews';
export default function Page() {
  return (
    <Gate>
      <DeploymentReviews family="activation" />
    </Gate>
  );
}
