'use client';
import { Text } from '@chakra-ui/react';
import { useEffect, useState } from 'react';
import {
  governedMakerVerificationPresent,
  onGovernedMakerVerificationChange,
} from '../lib/governed-step-up';
export function useGovernedMakerVerification() {
  const [blocked, setBlocked] = useState(false);
  useEffect(() => {
    const refresh = () => setBlocked(governedMakerVerificationPresent());
    refresh();
    return onGovernedMakerVerificationChange(refresh);
  }, []);
  return blocked;
}
export function GovernedMakerVerificationNotice({ blocked }: { blocked: boolean }) {
  return blocked ? (
    <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
      The original authenticator verification is unconfirmed and remains saved. Reconcile it with
      the Identity owner before another verification.
    </Text>
  ) : null;
}
