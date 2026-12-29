import { Gate } from '../../../components/gate';
import { WorkItemPage } from '../../../components/work-item-pages';
export default function Page() {
  return (
    <Gate>
      <WorkItemPage create />
    </Gate>
  );
}
