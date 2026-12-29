'use client';
import { Box } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { simulationActor } from '../lib/event-simulation';
import {
  legacyWorkloadPendingState,
  readWorkloadReview,
  workloadMakerPendingKey,
} from '../lib/workload-maker';
import { actorKey, useSession } from './session';
export function WorkloadDraftNotice() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data),
    key = actorKey(session.data).join(':'),
    [state, setState] = useState<{ key: string; kind: 'empty' | 'conflict' | 'saved' }>();
  useEffect(() => {
    if (!actor.success) {
      setState({ key, kind: 'empty' });
      return;
    }
    const current = readWorkloadReview(actor.data);
    try {
      if (
        legacyWorkloadPendingState(actor.data) !== 'empty' ||
        current.state === 'conflict' ||
        (current.state === 'saved' &&
          (current.value.review.resumeDraft || current.value.resumeSent)) ||
        (current.state === 'empty' && localStorage.getItem(workloadMakerPendingKey) !== null)
      ) {
        setState({ key, kind: 'conflict' });
        return;
      }
      setState({ key, kind: current.state });
    } catch {
      setState({ key, kind: 'conflict' });
    }
  }, [key]);
  if (state?.key !== key || state.kind === 'empty') return null;
  return (
    <Box className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
      {state.kind === 'conflict' ? (
        'Saved workload work belongs to another context, requires the existing Workbench, or could not be read. It has been preserved.'
      ) : (
        <>
          A workload review is saved.{' '}
          <Link className="text-[var(--ui-link)] underline" href="/workload-credentials/manage">
            Continue the saved review
          </Link>
          .
        </>
      )}
    </Box>
  );
}
