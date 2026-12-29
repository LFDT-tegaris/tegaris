import { moduleInventoryLimit } from '../../../services/module-registry/src/domain/module-release-limits';
import { z } from 'zod';
import { moduleSuccessorOperation } from '../../../packages/security-kernel/src/module-mutation-operations';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { moduleLifecycleRelease } from './module-lifecycle-review';
import { verifySessionActor } from './verify-session-actor';

// Browser-safe projection of the owner contract, whose server module imports node:crypto.
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const ref = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
const revision = z.string().regex(/^[1-9][0-9]{0,19}$/u);
const version = z.string().regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u);
const member = z.strictObject({
  targetRef: ref,
  moduleId: z.string().regex(/^pc\.[a-z][a-z0-9.-]{1,126}$/u),
  expectedRevision: revision,
  currentVersion: version,
  currentManifestDigest: digest,
  currentGeneration: revision,
  successorVersion: version,
  successorManifestDigest: digest,
});
export const moduleUpgradeCandidate = z
  .strictObject({
    actionIntentId: z.literal('ACT-MODULES_UPDATE_RESOURCE-V1'),
    actionIntentDigest: digest,
    expectedRevision: revision,
    targetRef: ref,
    sourceDigest: digest,
    successorDigest: digest,
    members: z.array(member).min(1).max(moduleInventoryLimit),
    evidence: z.strictObject({
      migrationStrategy: z.literal('EXPAND_MIGRATE_CONTRACT'),
      preservationDigest: digest,
      comparisonDigest: digest,
    }),
    reason: z.string().trim().min(10).max(1024),
  })
  .superRefine((value, ctx) => {
    const ids = value.members.map((x) => x.moduleId),
      targets = value.members.map((x) => x.targetRef);
    const anchor = value.members.find((x) => x.targetRef === value.targetRef);
    if (
      new Set(ids).size !== ids.length ||
      new Set(targets).size !== targets.length ||
      ids.some((x, i) => i > 0 && ids[i - 1]! >= x) ||
      !anchor ||
      anchor.expectedRevision !== value.expectedRevision
    )
      ctx.addIssue({ code: 'custom', message: 'Module successor group changed' });
  });
const snapshot = deploymentSnapshot.extend({ kind: z.literal('module-upgrade') });
export type ModuleUpgradeSnapshot = z.infer<typeof snapshot>;
export async function moduleUpgradeAction() {
  const op = moduleSuccessorOperation;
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
      'UPDATE_MODULES',
    ].join('\0'),
  );
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return {
    id: op.actionIntentId,
    digest: `sha256:${Array.from(new Uint8Array(hash))
      .map((x) => x.toString(16).padStart(2, '0'))
      .join('')}`,
  };
}
export async function validateModuleUpgradeSnapshot(
  actor: SimulationActor,
  id: string,
  raw: unknown,
  signal: AbortSignal,
) {
  const value = snapshot.parse(raw),
    candidate = moduleUpgradeCandidate.parse(value.candidate.candidate),
    action = await moduleUpgradeAction(),
    exact = `urn:openpc:resource:${id}`;
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== exact ||
    value.candidate.approvalRequestId !== exact ||
    value.approval.actionIntentId !== action.id ||
    value.candidate.actionIntentId !== action.id ||
    candidate.actionIntentId !== action.id ||
    candidate.actionIntentDigest !== action.digest ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    value.candidate.candidateDigest !== (await digestJson(candidate)) ||
    value.candidate.resourceRef !== candidate.targetRef ||
    value.candidate.expectedRevision !== candidate.expectedRevision ||
    value.candidate.redactedFields.length !== 0 ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Module successor request changed');
  if (value.result) {
    const result = moduleLifecycleRelease.parse(value.result),
      anchor = candidate.members.find((x) => x.targetRef === candidate.targetRef);
    if (
      !anchor ||
      result.moduleId !== candidate.targetRef ||
      (value.operation?.state === 'SUCCEEDED' &&
        value.operation.truthState === 'SUCCESS' &&
        (result.semanticVersion !== anchor.successorVersion ||
          result.manifestDigest !== anchor.successorManifestDigest))
    )
      throw Error('Module successor result changed');
  }
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
export async function readModuleUpgradeSnapshot(
  actor: SimulationActor,
  id: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  return validateModuleUpgradeSnapshot(
    actor,
    id,
    response.ok ? await response.json() : undefined,
    signal,
  );
}
export const moduleUpgradeDraftKey = 'openpc:module-upgrade-draft:v1',
  moduleUpgradeOriginalKey = 'openpc:reader-admission-original:v1',
  moduleUpgradeHistoryPrefix = 'openpc:module-upgrade-history:v1:';
export { moduleUpgradeVerificationKey } from './governed-step-up';
export const moduleUpgradeDraft = z.strictObject({
  actor: simulationActor,
  sourceId: z.uuidv7(),
  comparisonDigest: z.string().max(71),
  reason: z.string().max(1024),
});
export type ModuleUpgradeDraft = z.infer<typeof moduleUpgradeDraft>;
export const moduleUpgradeOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED']),
    requestKey: z.uuid(),
    reviewToken: z.string().min(80).max(1000000),
    candidateDigest: digest,
    candidate: moduleUpgradeCandidate,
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
export type ModuleUpgradeOriginal = z.infer<typeof moduleUpgradeOriginal>;
export function readModuleUpgradeOriginal() {
  const raw = localStorage.getItem(moduleUpgradeOriginalKey);
  return raw === null ? null : moduleUpgradeOriginal.parse(JSON.parse(raw));
}
export function readModuleUpgradeDraft() {
  const raw = localStorage.getItem(moduleUpgradeDraftKey);
  return raw === null ? null : moduleUpgradeDraft.parse(JSON.parse(raw));
}
