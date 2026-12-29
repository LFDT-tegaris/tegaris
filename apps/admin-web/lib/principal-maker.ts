import { z } from 'zod';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
const revision = z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const principalReviewKey = 'openpc:principal-workflow:v1',
  principalMakerPendingKey = 'openpc:principal-maker-attempt:v1';
export const principalReview = z.object({
  reviewToken: z.string().min(80).max(65536),
  approvalRequestId: z.uuid().optional(),
  review: z.object({
    reviewExpiresAt: z.number().int().positive().optional(),
    mutation: z.enum(['PROVISION', 'ACTIVATE', 'SUSPEND', 'REMOVE']),
    proposedPrincipal: z.object({
      principalId: z.uuid(),
      participantId: z.uuid(),
      displayLabel: z.string().min(1).max(160),
      kind: z.enum(['USER', 'WALLET', 'WORKLOAD', 'PLATFORM_OPERATOR']),
      state: z.enum(['PROVISIONED', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'OFFBOARDED']),
    }),
    expectedRevision: revision,
    candidateDigest: digest,
    reason: z.string().min(10).max(1024),
    stepUp: z.object({
      actionIntentId: z.string(),
      actionIntentDigest: digest,
      resourceId: z.uuid(),
      resourceDigest: digest,
    }),
  }),
});
export const principalMakerPending = z.strictObject({
  actor: simulationActor,
  phase: z.enum(['SUBMIT', 'COMMIT']),
  principalId: z.uuid(),
  candidateDigest: digest,
  approvalRequestId: z.uuid().optional(),
});
export type PrincipalReview = z.infer<typeof principalReview>;
export type PrincipalMakerPending = z.infer<typeof principalMakerPending>;
const envelope = z.object({ actor: simulationActor, value: principalReview });
export function readPrincipalReview(
  actor: SimulationActor,
): { state: 'empty' } | { state: 'conflict' } | { state: 'saved'; value: PrincipalReview } {
  try {
    const raw = localStorage.getItem(principalReviewKey);
    if (raw === null) return { state: 'empty' };
    const v = envelope.safeParse(JSON.parse(raw));
    if (!v.success || !sameSimulationActor(v.data.actor, actor)) return { state: 'conflict' };
    return { state: 'saved', value: v.data.value };
  } catch {
    return { state: 'conflict' };
  }
}
export function savePrincipalReview(
  actor: SimulationActor,
  next: PrincipalReview,
  expected?: PrincipalReview,
) {
  try {
    const current = readPrincipalReview(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(principalReview.parse(expected))
        : current.state !== 'empty')
    )
      return false;
    const saved = JSON.stringify({ actor, value: principalReview.parse(next) });
    localStorage.setItem(principalReviewKey, saved);
    return localStorage.getItem(principalReviewKey) === saved;
  } catch {
    return false;
  }
}
export function clearPrincipalReview(actor: SimulationActor, expected: PrincipalReview) {
  try {
    const current = readPrincipalReview(actor);
    if (
      current.state !== 'saved' ||
      JSON.stringify(current.value) !== JSON.stringify(principalReview.parse(expected))
    )
      return false;
    localStorage.removeItem(principalReviewKey);
    return localStorage.getItem(principalReviewKey) === null;
  } catch {
    return false;
  }
}
