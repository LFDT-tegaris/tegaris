import type { PoolClient } from 'pg';
import { administrativeOperation, administrativeOperations } from '@openpc/security-kernel';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { IdentityKernelError } from './identity-errors.js';

/** Check registered operation context without granting authority or selecting a target. */
export async function assertAdministrativeOperationContext(
  client: PoolClient,
  input: {
    readonly catalogOperationId?: string;
    readonly actionIntentId: string;
    readonly contextMode: 'PLATFORM' | 'PARTICIPANT';
  },
): Promise<void> {
  const catalogOperationId = input.catalogOperationId;
  if (!catalogOperationId) return;
  if (
    !administrativeOperations.some(
      (operation) => operation.catalogOperationId === catalogOperationId,
    )
  )
    return;

  const result = await client.query<{ resource_type: string; operation_class: string }>(
    `select resource_type,operation_class from control.action_intent where action_intent_id=$1`,
    [input.actionIntentId],
  );
  const action = result.rows[0];
  const operation =
    action &&
    administrativeOperation({
      catalogOperationId,
      actionIntentId: input.actionIntentId,
      resourceType: action.resource_type,
      operationClass: action.operation_class,
    });
  if (
    result.rowCount !== 1 ||
    !operation ||
    (operation.context !== input.contextMode &&
      !(operation.legacyPlatformContext && input.contextMode === 'PLATFORM'))
  )
    throw new IdentityKernelError(onboardingErrors.invalidAssignment);
}
