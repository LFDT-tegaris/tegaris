import { z } from 'zod';
import { moduleRegistrationOperation } from '../../../packages/security-kernel/src/module-mutation-operations';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { moduleLifecycleRelease } from './module-lifecycle-review';
import { verifySessionActor } from './verify-session-actor';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
// Browser-safe projection of module-command-contract; its owner module imports node:crypto.
export const moduleRegistrationCandidate = z.strictObject({
  name: z.string().regex(/^pc\.[a-z][a-z0-9.-]{1,126}$/u),
  semanticVersion: z.string().regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u),
  manifestDigest: digest,
  supportProfile: z.enum(['R1', 'FUTURE_CONDITIONAL', 'EXCLUDED']),
  actionIntentId: z.literal('ACT-MODULES_CREATE_RESOURCE-V1'),
  actionIntentDigest: digest,
  reason: z.string().min(1).max(1024),
});
const snapshotSchema = deploymentSnapshot.extend({ kind: z.literal('module-registration') });
export type ModuleRegistrationSnapshot = z.infer<typeof snapshotSchema>;
export async function moduleRegistrationAction() {
  const op = moduleRegistrationOperation;
  const bytes = new TextEncoder().encode(
    [
      op.actionIntentId,
      op.resourceType,
      op.operationClass,
      'HIGH',
      'true',
      'true',
      'true',
      'AUTHORIZED_TYPE_ONLY',
      'AUTHORIZED_MINIMAL',
      'CREATE_MODULES',
    ].join('\0'),
  );
  const value = await crypto.subtle.digest('SHA-256', bytes);
  return {
    id: op.actionIntentId,
    digest:
      'sha256:' +
      Array.from(new Uint8Array(value), (b) => b.toString(16).padStart(2, '0')).join(''),
  };
}
export async function validateModuleRegistrationSnapshot(
  actor: SimulationActor,
  id: string,
  raw: unknown,
  signal: AbortSignal,
) {
  const value = snapshotSchema.parse(raw),
    body = moduleRegistrationCandidate.parse(value.candidate.candidate),
    action = await moduleRegistrationAction(),
    exact = `urn:openpc:resource:${id}`;
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== exact ||
    value.candidate.approvalRequestId !== exact ||
    value.approval.actionIntentId !== action.id ||
    value.candidate.actionIntentId !== action.id ||
    body.actionIntentId !== action.id ||
    body.actionIntentDigest !== action.digest ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    value.candidate.candidateDigest !== (await digestJson(body)) ||
    value.candidate.expectedRevision !== '0' ||
    value.candidate.redactedFields.length !== 0 ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Module registration changed');
  if (value.result) {
    const result = moduleLifecycleRelease.parse(value.result);
    if (
      result.moduleId !== value.candidate.resourceRef ||
      (value.operation?.state === 'SUCCEEDED' &&
        value.operation.truthState === 'SUCCESS' &&
        (result.name !== body.name ||
          result.semanticVersion !== body.semanticVersion ||
          result.manifestDigest !== body.manifestDigest ||
          result.supportProfile !== body.supportProfile))
    )
      throw Error('Module result changed');
  }
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
export async function readModuleRegistrationSnapshot(
  actor: SimulationActor,
  id: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  return validateModuleRegistrationSnapshot(
    actor,
    id,
    response.ok ? await response.json() : undefined,
    signal,
  );
}

export const moduleRegistrationDraftKey = 'openpc:module-registration-draft:v1';
export const moduleRegistrationOriginalKey = 'openpc:reader-admission-original:v1';
export const moduleRegistrationHistoryPrefix = 'openpc:module-registration-history:v1:';
export const moduleRegistrationDraft = z.strictObject({
  actor: simulationActor,
  name: z.string().max(129),
  semanticVersion: z.string().max(40),
  manifestDigest: z.string().max(71),
  reason: z.string().max(1024),
});
export type ModuleRegistrationDraft = z.infer<typeof moduleRegistrationDraft>;
export const moduleRegistrationOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED']),
    requestKey: z.uuid(),
    reviewToken: z.string().min(80).max(1000000),
    candidateDigest: digest,
    candidate: moduleRegistrationCandidate,
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
    executionReviewToken: z.string().min(80).max(1000000).optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    operationId: z.uuidv7().optional(),
  })
  .superRefine((v, ctx) => {
    const count = [v.executionReviewToken, v.executionAttemptId, v.executionBusinessKey].filter(
      Boolean,
    ).length;
    if (
      (v.phase === 'PREPARED' && (!!v.checkerId || !!v.approvalId)) ||
      (v.phase === 'REQUESTING' && (!v.checkerId || !!v.approvalId)) ||
      (['APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED'].includes(v.phase) &&
        (!v.checkerId || !v.approvalId)) ||
      (count !== 0 && (count !== 3 || !['EXECUTING', 'COMPLETE'].includes(v.phase))) ||
      (v.phase === 'COMPLETE' && !v.operationId)
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type ModuleRegistrationOriginal = z.infer<typeof moduleRegistrationOriginal>;
export function readModuleRegistrationOriginal() {
  const raw = localStorage.getItem(moduleRegistrationOriginalKey);
  return raw === null ? null : moduleRegistrationOriginal.parse(JSON.parse(raw));
}
export function readModuleRegistrationDraft() {
  const raw = localStorage.getItem(moduleRegistrationDraftKey);
  return raw === null ? null : moduleRegistrationDraft.parse(JSON.parse(raw));
}
