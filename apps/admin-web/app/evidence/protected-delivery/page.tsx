import { Gate } from '../../../components/gate';
import { ProtectedProofDelivery } from '../../../components/protected-proof-delivery';
export default function Page() {
  return (
    <Gate>
      <ProtectedProofDelivery />
    </Gate>
  );
}
