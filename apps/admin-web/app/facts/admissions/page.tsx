import { Gate } from '../../../components/gate';
import { FactAdmissionLookup } from '../../../components/fact-admission-lookup';
export default function Page() {
  return (
    <Gate>
      <FactAdmissionLookup />
    </Gate>
  );
}
