import { Gate } from '../../components/gate';
import { UnavailableWorkspace } from '../../components/unavailable-workspace';

export default function Page() {
  return (
    <Gate>
      <UnavailableWorkspace kind="openexplorer" />
    </Gate>
  );
}
