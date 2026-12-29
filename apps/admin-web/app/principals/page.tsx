import { Gate } from '../../components/gate';
import { PrincipalDirectory } from '../../components/principal-directory';
export default function Page() {
  return (
    <>
      <Gate>
        <PrincipalDirectory />
      </Gate>
    </>
  );
}
