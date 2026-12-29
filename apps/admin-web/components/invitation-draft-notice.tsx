'use client';
import { Box } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import {
  invitationMakerPending,
  invitationMakerPendingKey,
  invitationSecret,
  invitationSecretKey,
  readInvitationReview,
} from '../lib/invitation-maker';
import { actorKey, useSession } from './session';
export function InvitationDraftNotice() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data),
    key = actorKey(session.data).join(':'),
    [state, setState] = useState<{
      key: string;
      kind: 'empty' | 'conflict' | 'saved' | 'pending' | 'complete';
      href?: string;
    }>();
  useEffect(() => {
    if (!actor.success) {
      setState({ key, kind: 'empty' });
      return;
    }
    try {
      const saved = readInvitationReview(actor.data),
        raw = localStorage.getItem(invitationMakerPendingKey),
        pending = raw !== null ? invitationMakerPending.parse(JSON.parse(raw)) : undefined,
        secretRaw = sessionStorage.getItem(invitationSecretKey),
        secret = secretRaw !== null ? invitationSecret.parse(JSON.parse(secretRaw)) : undefined;
      if (
        saved.state === 'conflict' ||
        (pending && !sameSimulationActor(pending.actor, actor.data)) ||
        (secret && !sameSimulationActor(secret.actor, actor.data))
      ) {
        setState({ key, kind: 'conflict' });
        return;
      }
      if (saved.state === 'saved') {
        const review = saved.value.review,
          change = review.candidate.change;
        setState({
          key,
          kind: 'saved',
          href:
            change.mutation === 'CREATE'
              ? '/invitations/manage'
              : `/invitations/manage?invitation=${review.resourceId}`,
        });
        return;
      }
      if (pending) {
        setState({
          key,
          kind: 'pending',
          href: `/invitations/manage?invitation=${pending.invitationId}`,
        });
        return;
      }
      if (secret?.completion) {
        setState({
          key,
          kind: 'complete',
          href: `/invitations/manage?invitation=${secret.invitationId}`,
        });
        return;
      }
      setState({ key, kind: secret ? 'conflict' : 'empty' });
    } catch {
      setState({ key, kind: 'conflict' });
    }
  }, [key]);
  if (state?.key !== key || state.kind === 'empty') return null;
  return (
    <Box className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
      {state.kind === 'conflict' ? (
        'Saved invitation work belongs to another context or could not be read. It has been preserved.'
      ) : (
        <>
          {state.kind === 'pending'
            ? 'An original invitation request needs attention.'
            : state.kind === 'complete'
              ? 'An acceptance link is ready in this tab.'
              : 'An invitation review is saved.'}{' '}
          <Link className="text-[var(--ui-link)] underline" href={state.href!}>
            Continue invitation work
          </Link>
          .
        </>
      )}
    </Box>
  );
}
