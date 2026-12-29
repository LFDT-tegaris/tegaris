import { z } from 'zod';
import { createRuntimeTargetSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { digestJson } from './deployment-transaction';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
import { factSourceReference } from './fact-source-kind';

export const runtimeDiscoveryKey = 'openpc:runtime-discovery-original:v1';
export const runtimeDiscoveryDraftKey = 'openpc:runtime-discovery-draft:v1';
export const runtimeDiscoveryHistoryPrefix = 'openpc:runtime-discovery-history:v1:';
export const runtimeDiscoveryAction = {
  id: 'ACT-RUNTIME_TARGETS_CREATE_RESOURCE-V1',
  digest: 'sha256:70d8f23d7478cdb5931bf58e6ce55cac2bd8eb69c0c1824ff4b74633f6c6d71e',
} as const;
export const runtimeDiscoveryDraft = z.strictObject({
  actor: simulationActor,
  targetId: z.string().max(36),
  reason: z.string().max(1024),
});
export const runtimeDiscoveryOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'SUBMITTING', 'COMPLETE']),
    requestKey: z.uuid(),
    preparedAt: z.number().int().nonnegative(),
    reviewToken: z.string().min(80).max(1000000),
    candidate: createRuntimeTargetSchema,
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    operationId: z.uuidv7().optional(),
    completion: z
      .object({
        operationId: z.uuidv7(),
        state: z.string(),
        truthState: z.string(),
        resourceRef: factSourceReference.nullable(),
        targetState: z.string().optional(),
        targetRevision: z.string().optional(),
      })
      .optional(),
  })
  .superRefine((value, ctx) => {
    const c = value.completion;
    if (
      (value.phase === 'PREPARED' && (value.operationId || c)) ||
      (value.phase === 'SUBMITTING' && c) ||
      (value.phase === 'COMPLETE' &&
        (!value.operationId ||
          !c ||
          value.operationId !== c.operationId ||
          !(
            (c.state === 'FAILED' && c.truthState === 'FAILED') ||
            (c.state === 'SUCCEEDED' &&
              c.truthState === 'SUCCESS' &&
              c.resourceRef &&
              c.targetState &&
              c.targetRevision)
          )))
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type RuntimeDiscoveryOriginal = z.infer<typeof runtimeDiscoveryOriginal>;
export function readRuntimeDiscoveryOriginal() {
  const raw = localStorage.getItem(runtimeDiscoveryKey);
  return raw === null ? null : runtimeDiscoveryOriginal.parse(JSON.parse(raw));
}
export function readRuntimeDiscoveryDraft() {
  const raw = localStorage.getItem(runtimeDiscoveryDraftKey);
  return raw === null ? null : runtimeDiscoveryDraft.parse(JSON.parse(raw));
}
export function runtimeDiscoveryPresent() {
  try {
    return (
      localStorage.getItem(runtimeDiscoveryKey) !== null ||
      localStorage.getItem(runtimeDiscoveryDraftKey) !== null
    );
  } catch {
    return true;
  }
}
export async function matchesRuntimeDiscoveryOriginal(
  original: RuntimeDiscoveryOriginal,
  actor: SimulationActor,
) {
  return (
    sameSimulationActor(original.actor, actor) &&
    original.candidate.participantId === `urn:openpc:participant:${actor.participantId}` &&
    original.candidate.actionIntentId === runtimeDiscoveryAction.id &&
    original.candidate.actionIntentDigest === runtimeDiscoveryAction.digest &&
    (await digestJson(original.candidate)) === original.candidateDigest
  );
}
