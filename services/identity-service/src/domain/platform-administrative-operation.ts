import type { PoolClient } from 'pg';
import { z } from 'zod';
import { administrativeOperation, administrativeOperations } from '@openpc/security-kernel';
import {
  runtimeCeilingReadTarget,
  runtimeCeilingOperationReadTarget,
} from '../db/runtime-ceiling-reads.js';
import {
  readAdministrativeAction,
  hasOwnedPlatformContext,
  hasOwnedActiveFoundationPolicy,
} from '../db/platform-administrative-operation-reads.js';

/** Resolve only server-registered Platform operations and their exact target. */
export async function platformAdministrativeOperationTarget(
  client: PoolClient,
  input: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly catalogOperationId?: string;
    readonly actionIntentId: string;
    readonly resourceId: string;
  },
): Promise<boolean | undefined> {
  if (!input.catalogOperationId) {
    if (
      input.actionIntentId === 'ACT-OPERATIONS_READ_OPERATION-V1' &&
      z.uuidv7().safeParse(input.resourceId).success
    )
      return (await runtimeCeilingOperationReadTarget(client, input)) ? true : undefined;
    if (
      input.actionIntentId !== 'ACT-PARTICIPANTS_READ_RESOURCE-V1' ||
      !z.uuidv7().safeParse(input.resourceId).success
    )
      return undefined;
    return (await runtimeCeilingReadTarget(client, input)) ? true : undefined;
  }
  if (
    !administrativeOperations.some(
      (operation) => operation.catalogOperationId === input.catalogOperationId,
    )
  )
    return undefined;
  const action = await readAdministrativeAction(client, input.actionIntentId);
  const operation =
    action &&
    administrativeOperation({
      catalogOperationId: input.catalogOperationId,
      actionIntentId: input.actionIntentId,
      resourceType: action.resource_type,
      operationClass: action.operation_class,
    });
  if (!operation || operation.context !== 'PLATFORM') return false;
  if (!z.uuidv7().safeParse(input.resourceId).success) return false;
  if (operation.target === 'NEW_PARTICIPANT') return input.resourceId !== input.participantId;
  if (operation.target === 'RUNTIME_CEILING') {
    return (
      input.resourceId !== input.participantId &&
      (await hasOwnedPlatformContext(client, input.participantId, input.privacyDomainId))
    );
  }
  if (operation.target !== 'ACTIVE_FOUNDATION_POLICY') return false;
  return hasOwnedActiveFoundationPolicy(
    client,
    input.participantId,
    input.resourceId,
    input.privacyDomainId,
  );
}
