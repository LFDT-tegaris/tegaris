import { Gate } from '../../components/gate';
import { ProviderDirectory } from '../../components/provider-directory';
export default function Page() {
  return (
    <>
      <Gate>
        <ProviderDirectory />
      </Gate>
    </>
  );
}
