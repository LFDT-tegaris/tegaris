'use client';
import { useEffect, useState, type ReactNode } from 'react';
import { simulationActor } from '../lib/event-simulation';
import { readRoleReview, roleMakerPendingKey } from '../lib/role-maker';
import { useSession } from './session';
const roleApprovalStorageKey = 'openpc:role-approval-attempt:v1';
/** The older Workbench does not share new-UI original-request coordination. */
export function RoleWorkbenchLink({
  children,
  href = '/govern/memberships?view=role-approvals',
}: {
  children: ReactNode;
  href?: string;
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
    try {
      return Boolean(
        actor &&
        localStorage.getItem(roleApprovalStorageKey) === null &&
        localStorage.getItem(roleMakerPendingKey(actor)) === null &&
        readRoleReview(actor).state !== 'conflict',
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
  if (!safe)
    return (
      <span className="text-xs text-[var(--ui-warning)]">
        Check saved role work before opening an older Workbench.
      </span>
    );
  return (
    <a
      className="secondary"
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
  );
}
