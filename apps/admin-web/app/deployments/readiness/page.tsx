import { Gate } from '../../../components/gate';
import { DeploymentReadinessPage } from '../../../components/deployment-pages';
export default function Page() {
  return (
    <Gate>
      <DeploymentReadinessPage />
    </Gate>
  );
}
