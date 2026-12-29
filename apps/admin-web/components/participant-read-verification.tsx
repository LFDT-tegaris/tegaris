'use client';

import { Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import type { SimulationActor } from '../lib/event-simulation';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import type { ParticipantReadVerification } from '../lib/participant-read-verification';
import { verifySessionActor } from '../lib/verify-session-actor';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { IdentityVerificationPanel } from './identity-verification-panel';

export function ParticipantReadVerificationPanel({
  actor,
  error,
  retry,
  description,
}: {
  actor: SimulationActor;
  error: ParticipantReadVerification;
  retry: () => Promise<unknown>;
  description: string;
}) {
  const pending = useRef<AbortController | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const blocked = useGovernedMakerVerification();
  useEffect(
    () => () => pending.current?.abort(),
    [actor.sessionId, actor.contextEpoch, error.step.resourceDigest],
  );

  async function verify() {
    if (pending.current || blocked) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setFailed(false);
    try {
      await performGovernedMakerStepUp({
        actor,
        step: error.step,
        originalRef: error.step.resourceId,
        candidateDigest: error.step.resourceDigest,
        signal: controller.signal,
        isCurrent: () => !controller.signal.aborted,
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', controller.signal),
      });
      if (!controller.signal.aborted) await retry();
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      pending.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <IdentityVerificationPanel
      description={description}
      onVerify={() => void verify()}
      busy={busy}
      disabled={blocked}
    >
      <GovernedMakerVerificationNotice blocked={blocked} />
      {failed && <Text role="alert">Identity verification could not be confirmed.</Text>}
    </IdentityVerificationPanel>
  );
}
