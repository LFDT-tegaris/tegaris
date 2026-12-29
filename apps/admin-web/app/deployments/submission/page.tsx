import { Gate } from '../../../components/gate';
import { DeploymentMaker } from '../../../components/deployment-maker';
export default function Page() {
  return (
    <Gate>
      <DeploymentMaker kind="deployment-submission" />
    </Gate>
  );
}
