import { z } from 'zod';
import { savedGroupReview } from './workbench-shared/lib/group-workflow';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
export const groupReviewKey = 'openpc:group-workflow:v1';
export const groupMakerPendingKey = 'openpc:group-maker-attempt:v1';
export const groupMakerPending = z.strictObject({
  actor: simulationActor,
  phase: z.enum(['SUBMIT', 'COMMIT']),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  groupId: z.uuid(),
  approvalRequestId: z.uuid().optional(),
});
export type GroupMakerPending = z.infer<typeof groupMakerPending>;
export type GroupReview = z.infer<typeof savedGroupReview>;
const envelope = z.strictObject({ actor: simulationActor, value: savedGroupReview });
export function readGroupReview(
  actor: SimulationActor,
): { state: 'empty' } | { state: 'conflict' } | { state: 'saved'; value: GroupReview } {
  try {
    const raw = localStorage.getItem(groupReviewKey);
    if (raw === null) return { state: 'empty' };
    const result = envelope.safeParse(JSON.parse(raw));
    if (!result.success || !sameSimulationActor(result.data.actor, actor))
      return { state: 'conflict' };
    return { state: 'saved', value: result.data.value };
  } catch {
    return { state: 'conflict' };
  }
}
export function saveGroupReview(
  actor: SimulationActor,
  next: GroupReview,
  expected?: GroupReview,
): boolean {
  try {
    const current = readGroupReview(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(savedGroupReview.parse(expected))
        : current.state !== 'empty')
    )
      return false;
    localStorage.setItem(
      groupReviewKey,
      JSON.stringify({ actor, value: savedGroupReview.parse(next) }),
    );
    return true;
  } catch {
    return false;
  }
}
export function clearGroupReview(actor: SimulationActor, expected: GroupReview): boolean {
  try {
    const raw = localStorage.getItem(groupReviewKey);
    if (!raw) return false;
    const value = envelope.parse(JSON.parse(raw));
    if (
      !sameSimulationActor(value.actor, actor) ||
      JSON.stringify(value.value) !== JSON.stringify(savedGroupReview.parse(expected))
    )
      return false;
    localStorage.removeItem(groupReviewKey);
    return localStorage.getItem(groupReviewKey) === null;
  } catch {
    return false;
  }
}
