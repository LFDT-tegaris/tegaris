import { z } from 'zod';
import { savedWorkloadReview } from './workbench-shared/lib/workload-workflow';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
export const workloadReviewKey = 'openpc:workload-workflow:v1',
  workloadMakerPendingKey = 'openpc:workload-maker-attempt:v1';
export const workloadMakerPending = z.strictObject({
  actor: simulationActor,
  phase: z.enum(['SUBMIT', 'COMMIT']),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  expectedRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  approvalRequestId: z.uuid().optional(),
});
export type WorkloadReview = z.infer<typeof savedWorkloadReview>;
export type WorkloadMakerPending = z.infer<typeof workloadMakerPending>;
const envelope = z.object({ actor: simulationActor, value: savedWorkloadReview });
export function legacyWorkloadPendingKey(actor: SimulationActor) {
  return `openpc:workload-workflow:v1:original:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}`;
}
export function legacyWorkloadPendingState(
  actor: SimulationActor,
): 'empty' | 'pending' | 'conflict' {
  try {
    const raw = localStorage.getItem(legacyWorkloadPendingKey(actor));
    if (raw === null) return 'empty';
    const pending = z.strictObject({
      command: z.enum(['SUBMIT', 'COMMIT', 'APPROVE']),
      candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
      expectedRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
      approvalRequestId: z.uuid().optional(),
    });
    const parsed = z
      .strictObject({ actor: simulationActor, value: pending.nullable() })
      .safeParse(JSON.parse(raw));
    if (
      !parsed.success ||
      parsed.data.actor.principalId !== actor.principalId ||
      parsed.data.actor.participantId !== actor.participantId ||
      parsed.data.actor.privacyDomainId !== actor.privacyDomainId
    )
      return 'conflict';
    return parsed.data.value === null ? 'empty' : 'pending';
  } catch {
    return 'conflict';
  }
}
export function readWorkloadReview(
  actor: SimulationActor,
): { state: 'empty' } | { state: 'conflict' } | { state: 'saved'; value: WorkloadReview } {
  try {
    const raw = localStorage.getItem(workloadReviewKey);
    if (raw === null) return { state: 'empty' };
    const value = envelope.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' };
    return { state: 'saved', value: value.data.value };
  } catch {
    return { state: 'conflict' };
  }
}
export function saveWorkloadReview(
  actor: SimulationActor,
  next: WorkloadReview,
  expected?: WorkloadReview,
) {
  try {
    const current = readWorkloadReview(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(savedWorkloadReview.parse(expected))
        : current.state !== 'empty')
    )
      return false;
    const saved = JSON.stringify({ actor, value: savedWorkloadReview.parse(next) });
    localStorage.setItem(workloadReviewKey, saved);
    return localStorage.getItem(workloadReviewKey) === saved;
  } catch {
    return false;
  }
}
export function clearWorkloadReview(actor: SimulationActor, expected: WorkloadReview) {
  try {
    const current = readWorkloadReview(actor);
    if (
      current.state !== 'saved' ||
      JSON.stringify(current.value) !== JSON.stringify(savedWorkloadReview.parse(expected))
    )
      return false;
    localStorage.removeItem(workloadReviewKey);
    return localStorage.getItem(workloadReviewKey) === null;
  } catch {
    return false;
  }
}
