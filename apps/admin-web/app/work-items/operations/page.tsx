import { Gate } from '../../../components/gate';
import { WorkItemOperations } from '../../../components/work-item-operations';

export default function Page() {
  return (
    <Gate>
      <WorkItemOperations />
    </Gate>
  );
}
