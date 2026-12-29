import { z } from 'zod';
import { moduleMutationOperation } from '../../../packages/security-kernel/src/module-mutation-operations';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';

const kindSchema = z.enum(['module-install', 'module-enable']);
export type ModuleLifecycleKind = z.infer<typeof kindSchema>;
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const ref = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
export const moduleLifecycleCandidate = z.strictObject({
  actionIntentId: z.enum(['ACT-MODULE_CREATE_INSTALL-V1', 'ACT-MODULE_ACTIVATE_RESOURCE-V1']),
  actionIntentDigest: digest,
  expectedRevision: z.string().regex(/^[1-9][0-9]{0,19}$/u),
  inputDigest: digest,
  reason: z.string().min(1).max(1024),
  targetRef: ref,
});
const snapshotSchema = deploymentSnapshot.extend({ kind: kindSchema });
export const moduleLifecycleRelease = z.object({
  moduleId: ref,
  name: z.string(),
  semanticVersion: z.string(),
  manifestDigest: digest,
  supportProfile: z.string(),
  state: z.string(),
  revision: z.string(),
});
export type ModuleLifecycleSnapshot = z.infer<typeof snapshotSchema>;
export async function moduleLifecycleAction(kind: ModuleLifecycleKind) {
  const operation = moduleMutationOperation(
    kind === 'module-install' ? 'MOD-OP-INSTALL' : 'MOD-OP-ENABLE',
  );
  if (!operation) throw Error('Module action unavailable');
  const evidence = kind === 'module-install' ? 'CREATE_MODULE' : 'ACTIVATE_MODULE';
  const bytes = new TextEncoder().encode(
    [
      operation.actionIntentId,
      operation.resourceType,
      operation.operationClass,
      'HIGH',
      'true',
      'true',
      'true',
      'AUTHORIZED_TYPE_ONLY',
      'AUTHORIZED_MINIMAL',
      evidence,
    ].join('\0'),
  );
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return {
    id: operation.actionIntentId,
    digest:
      'sha256:' + Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join(''),
  };
}
export async function validateModuleLifecycleSnapshot(
  actor: SimulationActor,
  id: string,
  raw: unknown,
  signal: AbortSignal,
) {
  const value = snapshotSchema.parse(raw),
    body = moduleLifecycleCandidate.parse(value.candidate.candidate),
    action = await moduleLifecycleAction(value.kind),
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
    value.candidate.resourceRef !== body.targetRef ||
    value.candidate.expectedRevision !== body.expectedRevision ||
    value.candidate.redactedFields.length !== 0 ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Module request changed');
  if (value.result) {
    const result = moduleLifecycleRelease.parse(value.result);
    if (
      result.moduleId !== body.targetRef ||
      (value.operation?.state === 'SUCCEEDED' &&
        value.operation.truthState === 'SUCCESS' &&
        body.inputDigest !==
          (await digestJson({
            targetRef: body.targetRef,
            expectedRevision: body.expectedRevision,
            manifestDigest: result.manifestDigest,
          })))
    )
      throw Error('Module result changed');
  }
  const response = await fetch(
    `/api/v1/ui/module-catalogue?${new URLSearchParams({ moduleId: body.targetRef })}`,
    { cache: 'no-store', signal },
  );
  const source = z
    .object({ actor: simulationActor, item: moduleLifecycleRelease })
    .parse(response.ok ? await response.json() : undefined);
  if (
    !sameSimulationActor(source.actor, actor) ||
    source.item.moduleId !== body.targetRef ||
    (value.approval.state === 'REQUESTED' &&
      (source.item.revision !== body.expectedRevision ||
        body.inputDigest !==
          (await digestJson({
            targetRef: body.targetRef,
            expectedRevision: body.expectedRevision,
            manifestDigest: source.item.manifestDigest,
          }))))
  )
    throw Error('Module source changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return { ...value, release: source.item };
}
export async function readModuleLifecycleSnapshot(
  actor: SimulationActor,
  id: string,
  kind: ModuleLifecycleKind,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = await validateModuleLifecycleSnapshot(
    actor,
    id,
    response.ok ? await response.json() : undefined,
    signal,
  );
  if (value.kind !== kind) throw Error('Module request kind changed');
  return value;
}
