import { z } from 'zod';
import { policyReleaseStorageKey } from './workbench-shared/components/policy-workflow-storage';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { administrationReservationPresent } from './administration-reservation-custody';
import { occurrenceStagePresent } from './occurrence-stage-custody';
const id = z.uuid(),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
export const releaseReview = z.object({
  reviewToken: z.string().min(80).max(65536),
  review: z.object({
    policyVersionId: id,
    checkerPrincipalId: id,
    manifestDigest: digest,
    dependencyClosureDigest: digest,
    reason: z.string().min(10).max(1024),
  }),
});
export const savedRelease = z.object({
  review: releaseReview.optional(),
  approvalId: id.optional(),
  releaseId: id.optional(),
  occurrenceId: id.optional(),
});
export type SavedRelease = z.infer<typeof savedRelease>;
const envelope = z.object({ actor: simulationActor, value: savedRelease });
export function readSavedRelease(
  actor: SimulationActor,
): { state: 'empty' | 'conflict' } | { state: 'saved'; value: SavedRelease } {
  try {
    const raw = localStorage.getItem(policyReleaseStorageKey);
    if (raw === null) return { state: 'empty' };
    const parsed = envelope.safeParse(JSON.parse(raw));
    return parsed.success && sameSimulationActor(parsed.data.actor, actor)
      ? { state: 'saved', value: parsed.data.value }
      : { state: 'conflict' };
  } catch {
    return { state: 'conflict' };
  }
}
export function saveRelease(
  actor: SimulationActor,
  value: SavedRelease,
  expected?: SavedRelease,
): boolean {
  try {
    const current = readSavedRelease(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(savedRelease.parse(expected))
        : current.state !== 'empty')
    )
      return false;
    localStorage.setItem(
      policyReleaseStorageKey,
      JSON.stringify({ actor, value: savedRelease.parse(value) }),
    );
    return true;
  } catch {
    return false;
  }
}
export const releasePending = z.object({
  command: z.enum(['SUBMIT_APPROVAL', 'CREATE_RELEASE', 'CREATE_OCCURRENCE']),
  policyVersionId: id,
  manifestDigest: digest,
  releaseId: id.optional(),
});
export type ReleasePending = z.infer<typeof releasePending>;
export function releasePendingKey(actor: SimulationActor) {
  return `openpc:policy-release-original:v1:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}`;
}
export async function releaseCommand(body: unknown) {
  const command = z.object({ command: z.string() }).parse(body).command;
  const response = await fetch('/api/v1/ui/policy-release-workbench', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok || response.status !== (command === 'PREVIEW' ? 201 : 202))
    throw Error('Policy release owner unavailable');
  return z.record(z.string(), z.unknown()).parse(await response.json());
}
export const lifecyclePending = z.object({
  kind: z.enum(['approvals', 'releases', 'activations']),
  id,
  command: z.enum(['APPROVE', 'PUBLISH', 'ACTIVATE', 'ROLLBACK', 'RECOVER', 'RETIRE']),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/),
  accepted: z.boolean(),
});
export type LifecyclePending = z.infer<typeof lifecyclePending>;
export function lifecyclePendingKey(actor: SimulationActor) {
  return `openpc:policy-lifecycle-original:v1:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}`;
}
export function lifecycleOriginalPresent(actor: SimulationActor) {
  try {
    return (
      readSavedRelease(actor).state !== 'empty' ||
      administrationReservationPresent() ||
      occurrenceStagePresent() ||
      localStorage.getItem(releasePendingKey(actor)) !== null ||
      localStorage.getItem(lifecyclePendingKey(actor)) !== null
    );
  } catch {
    return true;
  }
}
/** Preserve the completed review and original references before releasing the active slot. */
export function archiveSavedRelease(actor: SimulationActor, expected: SavedRelease): boolean {
  try {
    const raw = localStorage.getItem(policyReleaseStorageKey);
    if (!raw || !expected.review || !expected.occurrenceId) return false;
    const parsed = envelope.safeParse(JSON.parse(raw));
    if (
      !parsed.success ||
      !sameSimulationActor(parsed.data.actor, actor) ||
      JSON.stringify(parsed.data.value) !== JSON.stringify(savedRelease.parse(expected))
    )
      return false;
    const key = `openpc:policy-release:completed:v1:${expected.occurrenceId}`,
      previous = localStorage.getItem(key);
    if (previous !== null && previous !== raw) return false;
    if (previous === null) localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw || localStorage.getItem(policyReleaseStorageKey) !== raw)
      return false;
    localStorage.removeItem(policyReleaseStorageKey);
    return localStorage.getItem(policyReleaseStorageKey) === null;
  } catch {
    return false;
  }
}
