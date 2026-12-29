'use client';
import { useEffect, useState, type ReactNode } from 'react';
import { originalCustodyKey } from '../lib/grant-original-custody';
import { readGrantReview } from '../lib/grant-maker';
import { simulationActor } from '../lib/event-simulation';
import { Menu } from '@chakra-ui/react';
import { PageActionItem } from './page-actions';
import { useSession } from './session';
/** The older Workbench may retry an unresolved grant operation. */
export function GrantWorkbenchLink({
  href,
  menu = false,
  children,
}: {
  href: string;
  menu?: boolean;
  children: ReactNode;
}) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data),
    actor =
      parsed.success &&
      session.data?.authenticated &&
      session.data.contextMode === 'PARTICIPANT' &&
      !session.isError
        ? parsed.data
        : undefined;
  const key = actor ? originalCustodyKey(actor) : 'unavailable',
    [state, setState] = useState<{ key: string; safe: boolean }>();
  const safe = state?.key === key ? state.safe : undefined;
  function check() {
    try {
      return Boolean(
        actor && localStorage.getItem(key) === null && readGrantReview(actor).state !== 'conflict',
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
  if (menu && !safe)
    return (
      <Menu.Item value="grant-unavailable" disabled>
        Check saved grant first
      </Menu.Item>
    );
  if (menu && safe)
    return (
      <PageActionItem value="grant-workbench">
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
      <span className="text-xs text-[var(--ui-warning)]">
        Check the saved grant request before opening an older Workbench.
      </span>
    );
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
