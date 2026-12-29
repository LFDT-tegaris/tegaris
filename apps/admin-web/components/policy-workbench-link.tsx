'use client';
import { useEffect, useState, type ReactNode } from 'react';
import {
  policyAuthorPendingPresent,
  policyAuthorStateConflict,
  readSavedPolicy,
} from '../lib/policy-workbench-custody';
import { policySetCreationPresent } from '../lib/policy-set-custody';
import { simulationActor } from '../lib/event-simulation';
import { useSession } from './session';
import { Menu } from '@chakra-ui/react';
import { PageActionItem } from './page-actions';
import Link from 'next/link';
/** Older Workbench code can delete a foreign or malformed saved policy request. */
export function PolicyWorkbenchLink({
  href,
  className,
  menu = false,
  children,
}: {
  href: string;
  className?: string;
  menu?: boolean;
  children: ReactNode;
}) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  const actor =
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
    : 'unavailable';
  const [state, setState] = useState<{ key: string; safe: boolean }>();
  const safe = state?.key === key ? state.safe : undefined;
  function check() {
    return Boolean(
      actor &&
      !policySetCreationPresent() &&
      !policyAuthorPendingPresent() &&
      !policyAuthorStateConflict(actor),
    );
  }
  useEffect(() => {
    const refresh = () => setState({ key, safe: check() });
    refresh();
    window.addEventListener('storage', refresh);
    return () => window.removeEventListener('storage', refresh);
  }, [key]);
  if (menu && safe === undefined)
    return (
      <Menu.Item value="policy-workbench-checking" disabled>
        Checking saved work…
      </Menu.Item>
    );
  if (menu && !safe && policySetCreationPresent())
    return (
      <PageActionItem value="saved-policy-set">
        <Link href="/policies/sets/create">Review saved policy set</Link>
      </PageActionItem>
    );
  const pending = actor && !safe ? readSavedPolicy(actor) : undefined;
  if (menu && !safe && pending?.createIdempotencyKey && pending.policySetId)
    return (
      <PageActionItem value="saved-policy-version">
        <Link href={`/policies/sets/${pending.policySetId.slice(-36)}/author`}>
          Review saved policy version
        </Link>
      </PageActionItem>
    );
  if (menu && !safe)
    return (
      <Menu.Item value="policy-workbench-blocked" disabled>
        Check saved policy work first
      </Menu.Item>
    );
  if (menu)
    return (
      <PageActionItem value="policy-workbench">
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
  if (safe === undefined)
    return (
      <span
        aria-busy="true"
        className="inline-block h-8 w-36 animate-pulse rounded bg-[var(--ui-subtle)]"
      />
    );
  if (!safe)
    return (
      <span className="text-xs text-[var(--ui-warning)]">
        Saved policy work needs attention before opening an older Workbench.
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
