import { z } from 'zod';
import { configurationMutationOperation } from '../../../packages/security-kernel/src/configuration-operations';
import { updateRuntimeTargetSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { digestJson } from './deployment-transaction';
import { factSourceReference } from './fact-source-kind';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

export const runtimeActivationKey = 'openpc:runtime-activation-original:v1';
export const runtimeActivationDraftKey = 'openpc:runtime-activation-draft:v1';
export const runtimeActivationHistoryPrefix = 'openpc:runtime-activation-history:v1:';
export const runtimeActivationDraft = z.strictObject({
  actor: simulationActor,
  targetId: z.uuidv7(),
  reason: z.string().max(1024),
});
export const runtimeActivationCandidate = updateRuntimeTargetSchema
  .extend({ targetRef: factSourceReference })
  .strict();
export const runtimeActivationOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'SUBMITTING', 'COMPLETE']),
    requestKey: z.uuid(),
    preparedAt: z.number().int().nonnegative(),
    reviewToken: z.string().min(80).max(1000000),
    candidate: runtimeActivationCandidate,
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    operationId: z.uuidv7().optional(),
    completion: z
      .object({
        operationId: z.uuidv7(),
        state: z.string(),
        truthState: z.string(),
        targetState: z.string().optional(),
        targetRevision: z.string().optional(),
        desiredGenerationDigest: z.string().nullable().optional(),
        activeGenerationDigest: z.string().nullable().optional(),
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
              c.targetState &&
              c.targetRevision &&
              c.desiredGenerationDigest)
          )))
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type RuntimeActivationOriginal = z.infer<typeof runtimeActivationOriginal>;
export function readRuntimeActivationOriginal() {
  const raw = localStorage.getItem(runtimeActivationKey);
  return raw === null ? null : runtimeActivationOriginal.parse(JSON.parse(raw));
}
export function readRuntimeActivationDraft() {
  const raw = localStorage.getItem(runtimeActivationDraftKey);
  return raw === null ? null : runtimeActivationDraft.parse(JSON.parse(raw));
}
export function runtimeActivationPresent() {
  try {
    return (
      localStorage.getItem(runtimeActivationKey) !== null ||
      localStorage.getItem(runtimeActivationDraftKey) !== null
    );
  } catch {
    return true;
  }
}
export async function runtimeActivationAction() {
  const op = configurationMutationOperation('CFG-OP-UPDATE-RUNTIME-TARGET');
  const bytes = new TextEncoder().encode(
    [
      op.actionIntentId,
      op.resourceType,
      op.operationClass,
      'STANDARD',
      'false',
      'false',
      'true',
      'AUTHORIZED_ONLY',
      'REDACTED',
      'UPDATE_RUNTIME_TARGETS',
    ].join('\0'),
  );
  const sum = await crypto.subtle.digest('SHA-256', bytes);
  return {
    id: op.actionIntentId,
    digest:
      'sha256:' + Array.from(new Uint8Array(sum), (b) => b.toString(16).padStart(2, '0')).join(''),
  };
}
export async function matchesRuntimeActivationOriginal(
  original: RuntimeActivationOriginal,
  actor: SimulationActor,
) {
  const action = await runtimeActivationAction();
  return (
    sameSimulationActor(actor, original.actor) &&
    original.candidate.actionIntentId === action.id &&
    original.candidate.actionIntentDigest === action.digest &&
    (await digestJson(original.candidate)) === original.candidateDigest
  );
}
