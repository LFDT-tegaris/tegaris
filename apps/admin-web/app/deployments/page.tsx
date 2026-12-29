import { Gate } from '../../components/gate';
import { DeploymentOverview } from '../../components/deployment-pages';
export default function Page() {
  return (
    <Gate>
      <DeploymentOverview />
    </Gate>
  );
}
