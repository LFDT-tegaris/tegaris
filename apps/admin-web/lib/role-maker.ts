import { z } from 'zod';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

export const roleReviewKey = 'openpc:role-workflow:v1';
export const proposedRole = z.object({
  participantId: z.uuid(),
  id: z.uuid(),
  roleId: z.string(),
  displayName: z.string(),
  state: z.string(),
  actionIntentIds: z.array(z.string()),
  permissionOperationIds: z.array(z.string()).optional(),
  roleClass: z.literal('RUNTIME').optional(),
  runtimeCapabilityIds: z.array(z.string()).optional(),
  revision: z.string().optional(),
  origin: z.string().optional(),
});
export const stepUpBinding = z.object({
  actionIntentId: z.literal(onboardingActions.updateParticipant),
  actionIntentDigest: z.literal(onboardingActionDigests.updateParticipant),
  resourceId: z.uuid(),
  resourceDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
});
export const roleReview = z
  .object({
    reviewToken: z.string().min(80).max(65536),
    approvalRequestId: z.uuid().optional(),
    review: z.object({
      reviewExpiresAt: z.number().int().positive().optional(),
      mutation: z.enum(['CREATE', 'ARCHIVE']),
      expectedRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
      candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
      reason: z.string().min(10).max(1024),
      proposedRole,
      stepUp: stepUpBinding,
    }),
  })
  .refine(
    ({ review }) =>
      review.proposedRole.roleId === `urn:openpc:role:${review.proposedRole.id}` &&
      review.stepUp.resourceId === review.proposedRole.id &&
      review.stepUp.resourceDigest === review.candidateDigest &&
      (review.mutation === 'CREATE'
        ? review.expectedRevision === '0' && review.proposedRole.state === 'ACTIVE'
        : review.expectedRevision !== '0' && review.proposedRole.state === 'ARCHIVED'),
  );
export type RoleReview = z.infer<typeof roleReview>;
const envelope = z.object({ actor: simulationActor, value: roleReview });
export function readRoleReview(
  actor: SimulationActor,
): { state: 'empty' | 'conflict' } | { state: 'saved'; value: RoleReview } {
  try {
    const raw = localStorage.getItem(roleReviewKey);
    if (raw === null) return { state: 'empty' };
    const parsed = envelope.safeParse(JSON.parse(raw));
    return parsed.success && sameSimulationActor(parsed.data.actor, actor)
      ? { state: 'saved', value: parsed.data.value }
      : { state: 'conflict' };
  } catch {
    return { state: 'conflict' };
  }
}
export function saveRoleReview(
  actor: SimulationActor,
  next: RoleReview,
  expected?: RoleReview,
): boolean {
  try {
    const current = readRoleReview(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(roleReview.parse(expected))
        : current.state !== 'empty')
    )
      return false;
    localStorage.setItem(roleReviewKey, JSON.stringify({ actor, value: roleReview.parse(next) }));
    return true;
  } catch {
    return false;
  }
}
export function roleMakerPendingKey(actor: SimulationActor) {
  return `openpc:role-maker-original:v1:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}`;
}
export const roleMakerPending = z.object({
  phase: z.enum(['SUBMIT', 'COMMIT']),
  candidateDigest: z.string(),
  roleId: z.uuid(),
  approvalRequestId: z.uuid().optional(),
});
export type RoleMakerPending = z.infer<typeof roleMakerPending>;
export async function roleCommand(body: unknown) {
  const response = await fetch('/api/v1/ui/role-workbench', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('The role owner response is unavailable.');
  const command = z.object({ command: z.string() }).parse(body).command;
  const expected = command.startsWith('PREVIEW_') ? 201 : 202;
  if (response.status !== expected) throw Error('The role owner response could not be confirmed.');
  return z.record(z.string(), z.unknown()).parse(await response.json());
}

/** Preserve the verified browser review before releasing the active-workflow slot. */
export function archiveRoleReview(actor: SimulationActor, expected: RoleReview): boolean {
  try {
    const raw = localStorage.getItem(roleReviewKey);
    if (!raw) return false;
    const parsed = envelope.safeParse(JSON.parse(raw));
    if (
      !parsed.success ||
      !sameSimulationActor(parsed.data.actor, actor) ||
      JSON.stringify(parsed.data.value) !== JSON.stringify(roleReview.parse(expected))
    )
      return false;
    const key = `openpc:role-workflow:completed:v1:${expected.review.candidateDigest}`;
    const archived = localStorage.getItem(key);
    if (archived !== null && archived !== raw) return false;
    if (archived === null) localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw || localStorage.getItem(roleReviewKey) !== raw)
      return false;
    localStorage.removeItem(roleReviewKey);
    return localStorage.getItem(roleReviewKey) === null;
  } catch {
    return false;
  }
}
