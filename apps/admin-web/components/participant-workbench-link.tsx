'use client';
import { useEffect, useState, type ReactNode } from 'react';
import { z } from 'zod';
import { savedGroupReview } from '../lib/workbench-shared/lib/group-workflow';
import { savedInvitationReview } from '../lib/workbench-shared/lib/invitation-workflow';
import { savedWorkloadReview } from '../lib/workbench-shared/lib/workload-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { approvalStorageKey, type ApprovalFamily } from '../lib/participant-decision-storage';
import { useSession } from './session';

/** The old Workbench does not coordinate new-UI attempts and can remove foreign drafts. */
export function ParticipantWorkbenchLink({
  family,
  href,
  children,
}: {
  family: ApprovalFamily;
  href: string;
  children: ReactNode;
}) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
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
        family,
      ].join(':')
    : 'unavailable';
  const [state, setState] = useState<{ key: string; safe: boolean }>();
  const safe = state?.key === key ? state.safe : undefined;
  function check() {
    try {
      if (
        !actor ||
        localStorage.getItem(approvalStorageKey(family)) !== null ||
        (family === 'group' && localStorage.getItem('openpc:group-maker-attempt:v1') !== null) ||
        (family === 'principal' &&
          localStorage.getItem('openpc:principal-maker-attempt:v1') !== null) ||
        (family === 'workload' &&
          localStorage.getItem('openpc:workload-maker-attempt:v1') !== null) ||
        (family === 'invitation' &&
          localStorage.getItem('openpc:invitation-maker-attempt:v1') !== null)
      )
        return false;
      const raw = localStorage.getItem(`openpc:${family}-workflow:v1`);
      if (raw === null) return true;
      const saved = z
        .object({ actor: simulationActor, value: z.unknown() })
        .safeParse(JSON.parse(raw));
      return (
        saved.success &&
        sameSimulationActor(saved.data.actor, actor) &&
        (family === 'group'
          ? savedGroupReview.safeParse(saved.data.value).success
          : family === 'invitation'
            ? savedInvitationReview.safeParse(saved.data.value).success
            : family === 'workload'
              ? savedWorkloadReview.safeParse(saved.data.value).success
              : z
                  .object({
                    reviewToken: z.string().min(80),
                    review: z.object({
                      mutation: z.enum(['PROVISION', 'ACTIVATE', 'SUSPEND', 'REMOVE']),
                      candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
                    }),
                  })
                  .safeParse(saved.data.value).success)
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
      <span className="max-w-[280px] text-right text-xs text-[var(--ui-warning)]">
        Check saved {family} work before opening the older Workbench.{' '}
        <button
          type="button"
          className="cursor-pointer underline"
          onClick={() => setState({ key, safe: check() })}
        >
          Check again
        </button>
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
