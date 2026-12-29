import { Gate } from '../../../components/gate';
import { NotificationPage } from '../../../components/notification-pages';
export default function Page() {
  return (
    <Gate>
      <NotificationPage kind="notification" create />
    </Gate>
  );
}
