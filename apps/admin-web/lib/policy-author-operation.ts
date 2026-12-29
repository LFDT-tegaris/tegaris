import { z } from 'zod';
import { eventVersionOperationSchema } from './workbench-shared/components/event-policy/version-readback';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { policyAuthorStorageKey } from './workbench-shared/components/policy-workflow-storage';
import {
  readSavedPolicy,
  writeSavedPolicy,
  type SavedPolicyAuthorState,
} from './policy-workbench-custody';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const policyAuthorOperation = eventVersionOperationSchema.extend({
  intentDigest: digest,
  truthState: z.string(),
});
export type PolicyAuthorOperation = z.infer<typeof policyAuthorOperation>;
export function validatePolicyAuthorOperation(value: unknown, original: SavedPolicyAuthorState) {
  const operation = policyAuthorOperation.parse(value);
  if (
    !original.createIdempotencyKey ||
    !original.createActionDigest ||
    operation.idempotencyKey !== original.createIdempotencyKey ||
    operation.intentDigest !== original.createActionDigest ||
    (original.createOperationId && operation.operationId !== original.createOperationId)
  )
    throw Error('Original operation changed');
  return operation;
}
export async function readPolicyAuthorOperation(
  actor: SimulationActor,
  original: SavedPolicyAuthorState,
  signal: AbortSignal,
) {
  if (!original.createOperationId) throw Error('Original operation ID unavailable');
  const response = await fetch(
    `/api/v1/ui/event-policy-records?${new URLSearchParams({ operationId: original.createOperationId })}`,
    { cache: 'no-store', signal },
  );
  const envelope = z
    .object({ actor: simulationActor, record: policyAuthorOperation })
    .parse(response.ok ? await response.json() : undefined);
  if (!sameSimulationActor(envelope.actor, actor)) throw Error('Operation context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return validatePolicyAuthorOperation(envelope.record, original);
}
export async function confirmPolicyAuthorVersion(
  actor: SimulationActor,
  original: SavedPolicyAuthorState,
  operation: PolicyAuthorOperation,
  signal: AbortSignal,
) {
  validatePolicyAuthorOperation(operation, original);
  if (
    operation.state !== 'SUCCEEDED' ||
    operation.truthState !== 'SUCCESS' ||
    !operation.resourceRef
  )
    throw Error('Original operation is not complete');
  const versionId = operation.resourceRef.slice(-36);
  const response = await fetch(
    `/api/v1/ui/policy-release-workbench?${new URLSearchParams({ policyVersionId: versionId })}`,
    { cache: 'no-store', signal },
  );
  const value = z
    .object({
      version: z.object({
        policyVersionId: z.string(),
        policySetId: z.string(),
        semanticVersion: z.string(),
        normalizedPolicyDigest: digest,
        dependencyClosureDigest: digest,
      }),
    })
    .parse(response.ok ? await response.json() : undefined).version;
  if (
    value.policyVersionId !== operation.resourceRef ||
    value.policySetId !== original.policySetId ||
    value.semanticVersion !== original.semanticVersion ||
    (original.semanticDocument === undefined &&
      (value.normalizedPolicyDigest !== original.normalizedPolicyDigest ||
        value.dependencyClosureDigest !== original.dependencyClosureDigest))
  )
    throw Error('Policy version changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return versionId;
}
/** Retain the exact original and confirmed reference before releasing its pending slot. */
export function archiveConfirmedPolicyAuthor(
  actor: SimulationActor,
  original: SavedPolicyAuthorState,
  versionId: string,
) {
  try {
    const originalRaw = localStorage.getItem(policyAuthorStorageKey);
    if (
      !original.createOperationId ||
      !original.createIdempotencyKey ||
      originalRaw === null ||
      JSON.stringify(readSavedPolicy(actor)) !== JSON.stringify(original)
    )
      return false;
    const key = `openpc:policy-author:completed:v1:${original.createOperationId}`,
      value = JSON.stringify({ actor, original, versionId }),
      prior = localStorage.getItem(key);
    if (prior !== null && prior !== value) return false;
    if (prior === null) localStorage.setItem(key, value);
    if (
      localStorage.getItem(key) !== value ||
      localStorage.getItem(policyAuthorStorageKey) !== originalRaw ||
      JSON.stringify(readSavedPolicy(actor)) !== JSON.stringify(original)
    )
      return false;
    const next = {
      ...original,
      policyVersionId: versionId,
      createIdempotencyKey: undefined,
      createOperationId: undefined,
      createActionDigest: undefined,
    };
    return (
      writeSavedPolicy(actor, next, originalRaw) &&
      JSON.stringify(readSavedPolicy(actor)) === JSON.stringify(JSON.parse(JSON.stringify(next)))
    );
  } catch {
    return false;
  }
}
