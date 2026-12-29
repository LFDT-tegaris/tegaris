import { Gate } from '../../../components/gate';
import { ProviderReviewLookup } from '../../../components/provider-review-lookup';

export default function Page() {
  return (
    <>
      <Gate>
        <ProviderReviewLookup />
      </Gate>
    </>
  );
}
