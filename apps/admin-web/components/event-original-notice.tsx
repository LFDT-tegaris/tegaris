'use client';
import { Box, Text } from '@chakra-ui/react';
import { AlertTriangle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { eventPolicyAuthorStorageKey } from '../lib/workbench-shared/components/policy-workflow-storage';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';

const stored = z.object({
  actor: simulationActor,
  value: z.unknown(),
});
const outcome = z.object({
  outcome: z.enum(['UNKNOWN', 'ACCEPTED', 'REJECTED']),
});

/** Inspect only the original attempt's actor and outcome; never modify browser custody. */
export function EventOriginalNotice({ actor }: { actor: SimulationActor }) {
  const [state, setState] = useState<
    'clear' | 'unknown' | 'recorded' | 'other-context' | 'unavailable'
  >('clear');
  useEffect(() => {
    function inspect() {
      try {
        const raw = localStorage.getItem(eventPolicyAuthorStorageKey);
        if (raw === null) {
          setState('clear');
          return;
        }
        const parsed = stored.safeParse(JSON.parse(raw));
        if (!parsed.success) {
          setState('unavailable');
          return;
        }
        if (!sameSimulationActor(parsed.data.actor, actor)) {
          setState('other-context');
          return;
        }
        const value = outcome.safeParse(parsed.data.value);
        setState(
          !value.success
            ? 'unavailable'
            : value.data.outcome === 'UNKNOWN'
              ? 'unknown'
              : 'recorded',
        );
      } catch {
        setState('unavailable');
      }
    }
    inspect();
    const onStorage = (event: StorageEvent) => {
      if (event.key === eventPolicyAuthorStorageKey || event.key === null) inspect();
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  if (state === 'clear') return null;
  return (
    <Box
      role="status"
      className="mb-5 flex items-start gap-3 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
    >
      <AlertTriangle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div>
        <Text className="font-semibold">
          {state === 'unknown'
            ? 'A saved authoring attempt is marked unresolved'
            : state === 'recorded'
              ? 'A previous authoring attempt is saved'
              : state === 'other-context'
                ? 'An authoring attempt belongs to another context'
                : 'Saved authoring state could not be checked'}
        </Text>
        <Text className="mt-1 leading-6">
          {state === 'unknown'
            ? 'Keep the original request and reconcile its outcome before preparing another version. This view has not changed the saved attempt.'
            : state === 'recorded'
              ? 'Review the saved record in its original context before preparing another version. This view has not changed it.'
              : state === 'other-context'
                ? 'This browser contains an authoring record from another context. Return to its original context to review it before starting another version; this view has not changed the record.'
                : 'The saved browser record has not been changed. Restore its original context or investigate the record before preparing another version.'}
        </Text>
      </div>
    </Box>
  );
}
