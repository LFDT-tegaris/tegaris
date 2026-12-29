'use client';
import { Box } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { simulationActor } from '../lib/event-simulation';
import { principalMakerPendingKey, readPrincipalReview } from '../lib/principal-maker';
import { actorKey, useSession } from './session';
export function PrincipalDraftNotice() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data),
    key = actorKey(session.data).join(':'),
    [state, setState] = useState<{
      key: string;
      kind: 'empty' | 'conflict' | 'saved';
      href?: string;
    }>();
  useEffect(() => {
    if (!actor.success) {
      setState({ key, kind: 'empty' });
      return;
    }
    const current = readPrincipalReview(actor.data);
    if (current.state !== 'saved') {
      try {
        setState({
          key,
          kind:
            current.state === 'empty' && localStorage.getItem(principalMakerPendingKey) !== null
              ? 'conflict'
              : current.state,
        });
      } catch {
        setState({ key, kind: 'conflict' });
      }
      return;
    }
    const r = current.value.review;
    setState({
      key,
      kind: 'saved',
      href:
        r.mutation === 'PROVISION'
          ? '/principals/manage'
          : `/principals/manage?principal=${r.proposedPrincipal.principalId}`,
    });
  }, [key]);
  if (state?.key !== key || state.kind === 'empty') return null;
  return (
    <Box className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
      {state.kind === 'conflict' ? (
        'Saved principal work belongs to another context or could not be read. It has been preserved.'
      ) : (
        <>
          A principal review is saved.{' '}
          <Link className="text-[var(--ui-link)] underline" href={state.href!}>
            Continue the saved review
          </Link>
          .
        </>
      )}
    </Box>
  );
}
