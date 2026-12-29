'use client';

import { Box, Text } from '@chakra-ui/react';
import { AlertTriangle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import Link from 'next/link';
import { eventPolicyEditorStorageKey } from '../lib/workbench-shared/components/policy-workflow-storage';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';

const envelope = z.object({ actor: simulationActor, value: z.unknown() });
const draft = z.object({
  stage: z.enum(['identity', 'contract', 'readers', 'review']),
  policySetId: z.string(),
  semanticVersion: z.string(),
  reason: z.string(),
  definition: z.object({ rules: z.array(z.unknown()) }),
  policySetCreation: z.object({ outcome: z.enum(['UNKNOWN', 'ACCEPTED']) }).optional(),
});

type DraftStatus = 'clear' | 'draft' | 'unknown' | 'other-context' | 'unavailable';

/** Read only the custody envelope and creation state, never draft contents. */
export function EventDraftNotice({ actor }: { actor: SimulationActor }) {
  const [status, setStatus] = useState<DraftStatus>('clear');
  useEffect(() => {
    function inspect() {
      try {
        const raw = localStorage.getItem(eventPolicyEditorStorageKey);
        if (raw === null) return setStatus('clear');
        const saved = envelope.safeParse(JSON.parse(raw));
        if (!saved.success) return setStatus('unavailable');
        if (!sameSimulationActor(saved.data.actor, actor)) return setStatus('other-context');
        const value = draft.safeParse(saved.data.value);
        setStatus(
          !value.success
            ? 'unavailable'
            : value.data.policySetCreation?.outcome === 'UNKNOWN'
              ? 'unknown'
              : 'draft',
        );
      } catch {
        setStatus('unavailable');
      }
    }
    inspect();
    const onStorage = (event: StorageEvent) => {
      if (event.key === eventPolicyEditorStorageKey || event.key === null) inspect();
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
  if (status === 'clear') return null;
  const content = {
    'draft': [
      'An event policy draft is saved',
      'Continue the saved draft before starting another.',
    ],
    'unknown': [
      'Policy identity creation is unconfirmed',
      'Continue the original draft and reconcile its saved request before starting another.',
    ],
    'other-context': [
      'An event draft belongs to another context',
      'Return to its original context to review the saved draft before starting another. This view has not changed it.',
    ],
    'unavailable': [
      'Saved event draft could not be checked',
      'The browser record has not been changed. Investigate it before starting another draft.',
    ],
  }[status];
  return (
    <Box
      role="status"
      className="mb-5 flex items-start gap-3 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
    >
      <AlertTriangle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div>
        <Text className="font-semibold">{content[0]}</Text>
        <Text className="mt-1 leading-6">{content[1]}</Text>
        {(status === 'draft' || status === 'unknown') && (
          <Link href="/events/author" className="mt-2 inline-flex font-semibold underline">
            Continue saved draft
          </Link>
        )}
      </div>
    </Box>
  );
}
