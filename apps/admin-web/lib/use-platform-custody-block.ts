'use client';

import { useEffect, useState } from 'react';
import { onGovernedMakerVerificationChange } from './governed-step-up';
import {
  otherPlatformBootstrapOriginalPresent,
  platformCustodyChangedEvent,
} from './platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from './platform-envelope-custody';

/** Reflect retained work from other Platform workflows, including changes in another tab. */
export function usePlatformCustodyBlocked(ownKey: string) {
  const [blocked, setBlocked] = useState(false);
  useEffect(() => {
    const refresh = () =>
      setBlocked(otherPlatformBootstrapOriginalPresent(ownKey) || platformEnvelopeWorkPresent());
    const unsubscribe = onGovernedMakerVerificationChange(refresh);
    window.addEventListener('focus', refresh);
    window.addEventListener(platformCustodyChangedEvent, refresh);
    refresh();
    return () => {
      unsubscribe();
      window.removeEventListener('focus', refresh);
      window.removeEventListener(platformCustodyChangedEvent, refresh);
    };
  }, [ownKey]);
  return blocked;
}
