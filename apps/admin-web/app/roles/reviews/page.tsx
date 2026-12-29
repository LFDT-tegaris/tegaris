import { Gate } from '../../../components/gate';
import { RoleReviews } from '../../../components/role-reviews';
export default function Page() {
  return (
    <>
      <Gate>
        <RoleReviews />
      </Gate>
    </>
  );
}
