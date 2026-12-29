import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import {
  controlMutationForAction,
  identityMutationOperations,
  participantMutationOperations,
} from '@openpc/security-kernel';
import { foundationConfirmationAction } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { encodeFoundationPolicy, type FoundationPolicy } from './foundation-policy.js';
import { foundationApprovalActions } from './foundation-policy.js';
import { IdentityKernelError } from './identity-errors.js';

const requiredReads = [
  onboardingActions.createSession,
  onboardingActions.deleteSession,
  onboardingActions.readApproval,
  onboardingActions.readApprovals,
  foundationConfirmationAction,
] as const;
const requiredApprovals = [
  onboardingActions.createApproval,
  onboardingActions.updateApproval,
  onboardingActions.approveRequest,
] as const;

/** Validate the exact proposed successor both before review and under the commit lock. */
export async function assertFoundationPolicySuccessor(
  client: PoolClient,
  current: FoundationPolicy,
  next: FoundationPolicy,
  nowMs: number,
): Promise<void> {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  const digest = `sha256:${createHash('sha256').update(encodeFoundationPolicy(current)).digest('hex')}`;
  if (
    !Number.isSafeInteger(nowMs) ||
    current.validFromMs > nowMs ||
    current.validUntilMs <= nowMs ||
    next.revision !== current.revision + 1 ||
    next.predecessorDigest !== digest ||
    next.installationId !== current.installationId ||
    next.installationDigest !== current.installationDigest ||
    next.platformContextId !== current.platformContextId ||
    next.signerKeyId !== current.signerKeyId ||
    next.provisioningPolicyDigest !== current.provisioningPolicyDigest ||
    next.validFromMs < current.validFromMs ||
    next.validFromMs > nowMs ||
    next.validUntilMs !== current.validUntilMs ||
    !requiredReads.every((action) => next.readActions.includes(action)) ||
    !requiredApprovals.every((action) => next.approvalActions.includes(action))
  )
    throw denied();

  const actions = [
    ...new Set([
      ...next.readActions,
      ...next.approvalActions,
      ...next.mutations.map(([, action]) => action),
    ]),
  ];
  const selected = await client.query<{ action_intent_id: string; operation_class: string }>(
    'select action_intent_id,operation_class from control.action_intent where action_intent_id=any($1::text[])',
    [actions],
  );
  if (selected.rowCount !== actions.length) throw denied();
  const actionClasses = new Map(
    selected.rows.map((row) => [row.action_intent_id, row.operation_class]),
  );
  if (
    next.readActions.some(
      (action) =>
        (!current.readActions.includes(action) && actionClasses.get(action) !== 'READ') ||
        next.mutations.some(([, intent]) => intent === action),
    ) ||
    next.approvalActions.some(
      (action) => !foundationApprovalActions.some((allowed) => allowed === action),
    ) ||
    next.approvalActions.some(
      (action) =>
        next.readActions.includes(action) || next.mutations.some(([, intent]) => intent === action),
    )
  )
    throw denied();
  for (const [operation, action] of next.mutations) {
    const existing = current.mutations.some(
      ([id, intent]) => id === operation && intent === action,
    );
    const registered =
      controlMutationForAction(action, operation) ??
      [...identityMutationOperations, ...participantMutationOperations].find(
        (entry) => entry.catalogOperationId === operation && entry.actionIntentId === action,
      );
    if (
      !existing &&
      (!registered ||
        registered.catalogOperationId !== operation ||
        registered.actionIntentId !== action)
    )
      throw denied();
  }
}
