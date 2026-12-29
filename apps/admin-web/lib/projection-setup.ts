import { z } from 'zod';
import { configurationMutationOperation } from '../../../packages/security-kernel/src/configuration-operations';
import {
  createProjectionPlanSchema,
  projectionRecoverySchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
import { digestJson } from './deployment-transaction';
import { factSourceReference } from './fact-source-kind';

export const projectionSetupKey = 'openpc:projection-setup-original:v1';
export const projectionSetupDraftKey = 'openpc:projection-setup-draft:v1';
export const projectionSetupHistoryPrefix = 'openpc:projection-setup-history:v1:';
const sha256 = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const revision = z.string().regex(/^(0|[1-9][0-9]{0,19})$/u);
export const projectionFields = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('projections'),
    indexerProfileId: factSourceReference,
    planDigest: sha256,
    reason: z.string().trim().min(1).max(1024),
  }),
  z.strictObject({
    kind: z.literal('projection-validation'),
    targetRef: factSourceReference,
    expectedRevision: revision,
    inputDigest: sha256,
    reason: z.string().trim().min(1).max(1024),
  }),
]);
export type ProjectionFields = z.infer<typeof projectionFields>;
export const projectionDraft = z.strictObject({
  actor: simulationActor,
  kind: z.enum(['projections', 'projection-validation']),
  resourceId: z.uuidv7(),
  planDigest: z.string().max(100),
  reason: z.string().max(1024),
});
export const projectionOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'SUBMITTING', 'COMPLETE']),
    requestKey: z.uuid(),
    preparedAt: z.number().int().nonnegative(),
    reviewToken: z.string().min(80).max(1000000),
    fields: projectionFields,
    candidate: z.union([createProjectionPlanSchema, projectionRecoverySchema]),
    candidateDigest: sha256,
    operationId: z.uuidv7().optional(),
    completion: z
      .object({
        operationId: z.uuidv7(),
        state: z.string(),
        truthState: z.string(),
        resourceRef: factSourceReference.nullable(),
        planState: z.string().optional(),
        readiness: z.string().optional(),
        revision: z.string().optional(),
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
              c.planState &&
              c.readiness &&
              c.revision)
          )))
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type ProjectionOriginal = z.infer<typeof projectionOriginal>;
export function readProjectionOriginal() {
  const raw = localStorage.getItem(projectionSetupKey);
  return raw === null ? null : projectionOriginal.parse(JSON.parse(raw));
}
export function readProjectionDraft() {
  const raw = localStorage.getItem(projectionSetupDraftKey);
  return raw === null ? null : projectionDraft.parse(JSON.parse(raw));
}
export function projectionSetupPresent() {
  try {
    return (
      localStorage.getItem(projectionSetupKey) !== null ||
      localStorage.getItem(projectionSetupDraftKey) !== null
    );
  } catch {
    return true;
  }
}
export async function projectionCandidate(fields: ProjectionFields) {
  const creating = fields.kind === 'projections';
  const operation = configurationMutationOperation(
    creating ? 'CFG-OP-CREATE-PROJECTION-PLAN' : 'CFG-OP-RECOVER-PROJECTION-PLAN',
  );
  const evidence = creating ? 'CREATE_PROJECTION_PLANS' : 'RECOVER_PROJECTION_PLAN';
  const bytes = new TextEncoder().encode(
    [
      operation.actionIntentId,
      operation.resourceType,
      operation.operationClass,
      'STANDARD',
      'false',
      'false',
      'true',
      'AUTHORIZED_ONLY',
      'REDACTED',
      evidence,
    ].join('\0'),
  );
  const sum = await crypto.subtle.digest('SHA-256', bytes);
  const actionIntentDigest =
    'sha256:' + Array.from(new Uint8Array(sum), (b) => b.toString(16).padStart(2, '0')).join('');
  const { kind, ...input } = fields;
  return creating
    ? createProjectionPlanSchema.parse({
        ...input,
        readiness: 'UNKNOWN',
        actionIntentId: operation.actionIntentId,
        actionIntentDigest,
      })
    : projectionRecoverySchema.parse({
        ...input,
        actionIntentId: operation.actionIntentId,
        actionIntentDigest,
      });
}
export async function matchesProjectionOriginal(value: ProjectionOriginal, actor: SimulationActor) {
  return (
    sameSimulationActor(value.actor, actor) &&
    (await digestJson(value.candidate)) === value.candidateDigest &&
    (await digestJson(await projectionCandidate(value.fields))) === value.candidateDigest
  );
}
