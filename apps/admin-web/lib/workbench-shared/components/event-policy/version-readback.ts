import { z } from 'zod';
import { policyVersionCreateOperation } from '../../../../../../packages/security-kernel/src/policy-lifecycle-operations';
import {
  eventPolicyLifecycleReadSchema,
  eventLifecycleRepresentation,
} from '../../../../../../services/module-registry/src/event-policy-read-contract';
import type { EventPolicyVersionSubmission } from '../../../../../../services/module-registry/src/event-policy-contract';
import { eventActorKey, eventActorSchema } from '../../lib/event-contracts';
import type { PolicyWorkflowActorBinding } from '../policy-workflow-storage';

export const eventVersionReferenceSchema = z
  .string()
  .regex(
    /^urn:openpc:policy-version:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );

export const eventVersionOperationSchema = z.object({
  operationId: z.uuidv7(),
  actionIntentId: z.literal(policyVersionCreateOperation.actionIntentId),
  idempotencyKey: z.string().min(1),
  resourceRef: eventVersionReferenceSchema.nullable(),
  state: z.enum(['ACCEPTED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'WRITE_AMBIGUITY']),
});

export function assertOriginalEventVersionOperation(
  operation: z.infer<typeof eventVersionOperationSchema>,
  key: string,
  operationId?: string,
): void {
  if (operation.idempotencyKey !== key || (operationId && operation.operationId !== operationId))
    throw new Error('Original operation identity mismatch');
}

export class EventVersionReadUnavailable extends Error {
  constructor() {
    super('Original owner record unavailable');
  }
}

async function readRecord<T>(
  actor: PolicyWorkflowActorBinding,
  query: URLSearchParams,
  schema: z.ZodType<T>,
): Promise<T> {
  const response = await fetch(`/api/v1/ui/event-policy-records?${query}`, {
    cache: 'no-store',
    signal: AbortSignal.timeout(15_000),
  }).catch(() => {
    throw new EventVersionReadUnavailable();
  });
  if (!response.ok) throw new EventVersionReadUnavailable();
  const value = z.object({ actor: eventActorSchema, record: schema }).parse(await response.json());
  if (eventActorKey(value.actor) !== eventActorKey(actor))
    throw new Error('Owner read context changed');
  return value.record;
}

export function readEventVersionOperation(actor: PolicyWorkflowActorBinding, operationId: string) {
  return readRecord(actor, new URLSearchParams({ operationId }), eventVersionOperationSchema);
}

/** Verify the immutable owner relationship, rather than treating the operation
 * acknowledgement or a cached summary as proof of the selected saved version.
 * The idempotency owner binds the complete original body, including predicates. */
export async function verifySavedEventVersion(
  actor: PolicyWorkflowActorBinding,
  versionRef: string,
  draft: EventPolicyVersionSubmission,
): Promise<void> {
  const record = await readRecord(
    actor,
    new URLSearchParams({
      versionId: versionRef.slice(-36),
      representation: eventLifecycleRepresentation,
    }),
    eventPolicyLifecycleReadSchema,
  );
  if (
    record.policyVersionId !== versionRef ||
    record.policySetId !== draft.policySetId ||
    record.semanticVersion !== draft.semanticVersion
  )
    throw new Error('Saved event version does not match the original intent');
  if ('eventWithdrawal' in draft) {
    if (
      record.kind !== 'WITHDRAW' ||
      record.events.length !== 0 ||
      record.sourcePolicyVersionId !== draft.eventWithdrawal.sourcePolicyVersionId
    )
      throw new Error('Saved withdrawal does not match the original source');
    return;
  }
  const expected = draft.eventAuthoring;
  if (
    record.kind !== 'UPSERT' ||
    record.roleId !== expected.roleId ||
    record.runtimeBindingId !== expected.runtimeBindingId ||
    record.bindingRevision !== expected.bindingRevision ||
    record.abiDigest !== expected.abiDigest ||
    record.events.length !== expected.events.length ||
    expected.events.some(
      (event) => !record.events.some((saved) => saved.signature === event.signature),
    )
  )
    throw new Error('Saved event version does not match the original intent');
}
