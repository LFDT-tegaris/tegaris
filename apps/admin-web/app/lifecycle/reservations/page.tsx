import { Gate } from '../../../components/gate';
import { AdministrationReservations } from '../../../components/administration-reservations';

export default function Page() {
  return (
    <Gate>
      <AdministrationReservations />
    </Gate>
  );
}
