import { Gate } from '../../components/gate';
import { AuthenticatorList } from '../../components/authenticator-list';
export default function Page() {
  return (
    <>
      <Gate>
        <AuthenticatorList />
      </Gate>
    </>
  );
}
