import { Gate } from '../../components/gate';
import { PrincipalDirectory } from '../../components/principal-directory';
export default function AssignmentsPage() {
  return (
    <Gate>
      <PrincipalDirectory assignments />
    </Gate>
  );
}
