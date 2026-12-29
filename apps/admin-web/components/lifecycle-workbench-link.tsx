'use client';
import { useEffect, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { simulationActor } from '../lib/event-simulation';
import { lifecyclePendingKey, readSavedRelease, releasePendingKey } from '../lib/release-maker';
import { policyAuthorPendingPresent, readSavedPolicy } from '../lib/policy-workbench-custody';
import { useSession } from './session';
export function LifecycleWorkbenchLink({ href, children }: { href: string; children: ReactNode }) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data),
    actor =
      parsed.success &&
      session.data?.authenticated &&
      session.data.contextMode === 'PARTICIPANT' &&
      !session.isError
        ? parsed.data
        : undefined;
  const key = actor
      ? [
          actor.sessionId,
          actor.principalId,
          actor.participantId,
          actor.privacyDomainId,
          actor.contextEpoch,
        ].join(':')
      : 'unavailable',
    [state, setState] = useState<{ key: string; safe: boolean }>(),
    safe = state?.key === key ? state.safe : undefined;
  function check() {
    try {
      return Boolean(
        actor &&
        !policyAuthorPendingPresent() &&
        localStorage.getItem(releasePendingKey(actor)) === null &&
        localStorage.getItem(lifecyclePendingKey(actor)) === null &&
        readSavedRelease(actor).state !== 'conflict',
      );
    } catch {
      return false;
    }
  }
  useEffect(() => {
    const refresh = () => setState({ key, safe: check() });
    refresh();
    window.addEventListener('storage', refresh);
    return () => window.removeEventListener('storage', refresh);
  }, [key]);
  if (safe === undefined)
    return (
      <span
        aria-busy="true"
        className="inline-block h-8 w-36 animate-pulse rounded bg-[var(--ui-subtle)]"
      />
    );
  if (!safe) {
    const original = actor && policyAuthorPendingPresent() ? readSavedPolicy(actor) : undefined;
    return (
      <span className="text-xs text-[var(--ui-warning)]">
        {original?.createIdempotencyKey && original.policySetId ? (
          <Link href={`/policies/sets/${original.policySetId.slice(-36)}/author`}>
            Review saved policy version before opening Workbench.
          </Link>
        ) : (
          'Check saved policy and lifecycle work before opening an older Workbench.'
        )}
      </span>
    );
  }
  return (
    <a
      href={href}
      className="secondary"
      onClick={(event) => {
        if (!check()) {
          event.preventDefault();
          setState({ key, safe: false });
        }
      }}
    >
      {children}
    </a>
  );
}
