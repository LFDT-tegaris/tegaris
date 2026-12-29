import { BackLink } from '../../../components/back-link';
import { Gate } from '../../../components/gate';
import { EventAuthoring, EventAuthoringHeading } from '../../../components/event-authoring';
import { Suspense } from 'react';
import { DetailsSkeleton } from '../../../components/details-skeleton';
export default function Page() {
  return (
    <>
      <BackLink href="/events">Event policies</BackLink>
      <Suspense
        fallback={
          <div className="mb-6">
            <h1>Event policy</h1>
          </div>
        }
      >
        <EventAuthoringHeading />
      </Suspense>
      <Gate>
        <Suspense
          fallback={
            <DetailsSkeleton labels={['Workspace', 'Source policy']} status="Loading authoring…" />
          }
        >
          <EventAuthoring />
        </Suspense>
      </Gate>
    </>
  );
}
