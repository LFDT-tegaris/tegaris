import { Suspense } from 'react';
import { SessionSkeleton } from '../../../components/details-skeleton';
import { PlatformContracts } from '../../../components/platform-contracts';

export default function Page() {
  return (
    <Suspense fallback={<SessionSkeleton />}>
      <PlatformContracts />
    </Suspense>
  );
}
