'use client';

import { useEffect, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { PageActionItem } from './page-actions';
import {
  eventPolicyAuthorStorageKey,
  eventPolicyEditorStorageKey,
} from '../lib/workbench-shared/components/policy-workflow-storage';
import { validEventEditorDraft } from '../lib/workbench-shared/components/event-policy/use-editor-draft';
import { eventPolicyStateConflict, validEventVersionIntent } from '../lib/event-workbench-custody';
import { simulationActor } from '../lib/event-simulation';
import { useSession } from './session';
import { policySetCreationPresent } from '../lib/policy-set-custody';

/** The running older Workbench can remove a foreign or malformed browser record. */
export function EventWorkbenchLink({
  href,
  menu = false,
  className,
  children,
}: {
  href: string;
  menu?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  const actor =
    parsed.success &&
    session.data?.authenticated &&
    !session.isError &&
    session.data.contextMode === 'PARTICIPANT'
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
    : 'unavailable';
  const [state, setState] = useState<{ key: string; safe: boolean }>();
  const safe = state?.key === key ? state.safe : undefined;
  function check() {
    return Boolean(
      actor &&
      !policySetCreationPresent() &&
      !eventPolicyStateConflict(eventPolicyEditorStorageKey, actor, validEventEditorDraft) &&
      !eventPolicyStateConflict(eventPolicyAuthorStorageKey, actor, validEventVersionIntent),
    );
  }
  useEffect(() => {
    const refresh = () => setState({ key, safe: check() });
    refresh();
    window.addEventListener('storage', refresh);
    return () => window.removeEventListener('storage', refresh);
  }, [
    actor?.sessionId,
    actor?.principalId,
    actor?.participantId,
    actor?.privacyDomainId,
    actor?.contextEpoch,
  ]);
  if (safe === undefined)
    return (
      <span
        aria-busy="true"
        className="inline-block h-8 w-36 animate-pulse rounded bg-[var(--ui-subtle)]"
      />
    );
  if (menu && !safe)
    return (
      <PageActionItem value="saved-event">
        <Link href={policySetCreationPresent() ? '/policies/sets/create' : '/events/author'}>
          {policySetCreationPresent() ? 'Review saved policy set' : 'Review saved event work'}
        </Link>
      </PageActionItem>
    );
  if (menu && safe)
    return (
      <PageActionItem value="event-workbench">
        <a
          href={href}
          onClick={(event) => {
            if (!check()) {
              event.preventDefault();
              setState({ key, safe: false });
            }
          }}
        >
          {children}
        </a>
      </PageActionItem>
    );
  if (!safe)
    return (
      <span className="inline-flex flex-wrap items-center gap-2 text-xs text-[var(--ui-warning)]">
        <span>Saved event work needs attention.</span>
        <Link href={policySetCreationPresent() ? '/policies/sets/create' : '/events/author'}>
          Review saved work
        </Link>
      </span>
    );
  return (
    <a
      href={href}
      className={className}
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
