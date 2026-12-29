import { Gate } from '../../../components/gate';
import { ProviderChangeMaker } from '../../../components/provider-change-maker';
export default function Page() {
  return (
    <Gate>
      <ProviderChangeMaker />
    </Gate>
  );
}
