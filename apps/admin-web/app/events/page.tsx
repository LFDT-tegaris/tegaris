import { Gate } from '../../components/gate';
import { EventCatalogue } from '../../components/event-catalogue';
import { EventPageHeader } from '../../components/event-page-header';
export default function Events() {
  return (
    <>
      <EventPageHeader />
      <Gate>
        <EventCatalogue />
      </Gate>
    </>
  );
}
