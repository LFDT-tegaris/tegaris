import { Gate } from '../../components/gate';
import { AccessReviewLookup } from '../../components/access-review-lookup';
export default function Page() {
  return (
    <Gate>
      <AccessReviewLookup />
    </Gate>
  );
}
