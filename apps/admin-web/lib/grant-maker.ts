import { z } from 'zod';
import {
  savedGrantReview,
  type GrantReview,
} from './workbench-shared/components/grant-workflow-contract';
import {
  onboardingActionDigests,
  onboardingActions,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
export type { GrantReview };
export const grantReviewKey = 'openpc:grant-workflow:v1';
const envelope = z.object({ actor: simulationActor, value: savedGrantReview });
export function validGrantReview(value: unknown, actor: SimulationActor): value is GrantReview {
  const parsed = savedGrantReview.safeParse(value);
  if (!parsed.success) return false;
  const r = parsed.data.review,
    g = r.proposedGrant,
    action =
      r.mutation === 'CREATE'
        ? onboardingActions.createMember
        : onboardingActions.updateParticipant,
    digest =
      r.mutation === 'CREATE'
        ? onboardingActionDigests.createMember
        : onboardingActionDigests.updateParticipant;
  return (
    g.participantId === actor.participantId &&
    g.privacyDomainIds.length === 1 &&
    g.privacyDomainIds[0] === actor.privacyDomainId &&
    g.id === r.resourceId &&
    (r.kind === 'assignment') === 'principalId' in g &&
    r.stepUp.actionIntentId === action &&
    r.stepUp.actionIntentDigest === digest &&
    r.stepUp.resourceId === g.id &&
    r.stepUp.resourceDigest === r.candidateDigest &&
    (r.mutation === 'CREATE'
      ? r.expectedRevision === '0' && g.state === 'ACTIVE'
      : r.mutation === 'NARROW_SCOPE'
        ? r.kind === 'assignment' &&
          r.expectedRevision !== '0' &&
          r.previousScopeDigest !== undefined &&
          r.previousScopeDigest !== g.scopeDigest &&
          g.state === 'ACTIVE'
        : g.state === 'REVOKED') &&
    parsed.data.reviewToken.length >= 80 &&
    parsed.data.reviewToken.length <= 65536
  );
}
export function readGrantReview(
  actor: SimulationActor,
): { state: 'empty' | 'conflict' } | { state: 'saved'; value: GrantReview } {
  try {
    const raw = localStorage.getItem(grantReviewKey);
    if (raw === null) return { state: 'empty' };
    const parsed = envelope.safeParse(JSON.parse(raw));
    return parsed.success &&
      sameSimulationActor(parsed.data.actor, actor) &&
      validGrantReview(parsed.data.value, actor)
      ? { state: 'saved', value: parsed.data.value }
      : { state: 'conflict' };
  } catch {
    return { state: 'conflict' };
  }
}
export function saveGrantReview(
  actor: SimulationActor,
  next: GrantReview,
  expected?: GrantReview,
): boolean {
  try {
    const current = readGrantReview(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(savedGrantReview.parse(expected))
        : current.state !== 'empty') ||
      !validGrantReview(next, actor)
    )
      return false;
    localStorage.setItem(
      grantReviewKey,
      JSON.stringify({ actor, value: savedGrantReview.parse(next) }),
    );
    return true;
  } catch {
    return false;
  }
}
export function archiveGrantReview(actor: SimulationActor, expected: GrantReview): boolean {
  try {
    const raw = localStorage.getItem(grantReviewKey);
    if (!raw) return false;
    const parsed = envelope.safeParse(JSON.parse(raw));
    if (
      !parsed.success ||
      !sameSimulationActor(parsed.data.actor, actor) ||
      JSON.stringify(parsed.data.value) !== JSON.stringify(savedGrantReview.parse(expected))
    )
      return false;
    const key = `openpc:grant-workflow:completed:v1:${expected.review.candidateDigest}`,
      archived = localStorage.getItem(key);
    if (archived !== null && archived !== raw) return false;
    if (archived === null) localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw || localStorage.getItem(grantReviewKey) !== raw)
      return false;
    localStorage.removeItem(grantReviewKey);
    return localStorage.getItem(grantReviewKey) === null;
  } catch {
    return false;
  }
}
export async function grantCommand(body: unknown) {
  const response = await fetch('/api/v1/ui/grant-workbench', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Grant owner unavailable');
  const command = z.object({ command: z.string() }).parse(body).command;
  const expected = command.startsWith('PREVIEW_') ? 201 : 202;
  if (response.status !== expected) throw Error('Grant response unconfirmed');
  return z.record(z.string(), z.unknown()).parse(await response.json());
}
