import {
  configurationMutationOperation,
  policySetDraftOperation,
} from './configuration-operations.js';
import { identityMutationOperations } from './identity-mutation-operations.js';
import { onboardingActions, onboardingOperations } from './onboarding-identifiers.js';
import { participantMutationOperations } from './participant-mutation-operations.js';
import { foundationConfirmationAction } from './foundation-policy-contract.js';
import { participantAdministrativeReadActions } from './administrative-operations.js';

/** Exact, supported mutations that may be selected for an immutable scoped role. */
const supportedOperations = [
  onboardingOperations.createInvitation,
  onboardingOperations.resendInvitation,
  onboardingOperations.revokeInvitation,
  onboardingOperations.removeMembership,
  onboardingOperations.createRole,
  onboardingOperations.archiveRole,
  onboardingOperations.createAssignment,
  onboardingOperations.revokeAssignment,
  onboardingOperations.narrowAssignmentScope,
  policySetDraftOperation.catalogOperationId,
] as const;

export const participantAdministrationPermissions = Object.freeze(
  supportedOperations.map((catalogOperationId) => {
    const matches = [...identityMutationOperations, ...participantMutationOperations].filter(
      (operation) => operation.catalogOperationId === catalogOperationId,
    );
    const policy =
      catalogOperationId === policySetDraftOperation.catalogOperationId
        ? configurationMutationOperation(catalogOperationId)
        : undefined;
    const operation = policy ?? matches[0];
    if (!operation || (policy ? matches.length !== 0 : matches.length !== 1))
      throw new Error(`Invalid Participant permission registration: ${catalogOperationId}`);
    return Object.freeze({
      catalogOperationId: operation.catalogOperationId,
      actionIntentId: operation.actionIntentId,
      resourceType: operation.resourceType,
      operationClass: operation.operationClass,
      makerCheckerRequired: operation.makerCheckerRequired,
    });
  }),
);

/** Resolve exact operation IDs only; this describes permissions and grants no authority. */
export function resolveParticipantAdministrationPermissions(operationIds: readonly string[]) {
  if (operationIds.length === 0 || new Set(operationIds).size !== operationIds.length)
    return undefined;
  const permissions = operationIds.map((id) =>
    participantAdministrationPermissions.find((permission) => permission.catalogOperationId === id),
  );
  if (permissions.some((permission) => permission === undefined)) return undefined;
  return permissions as readonly (typeof participantAdministrationPermissions)[number][];
}

/** Each selected operation must also be present in the enclosing signed action scope. */
export function participantRoleOperationsMatchActions(
  operationIds: readonly string[],
  actionIntentIds: readonly string[],
): boolean {
  const permissions = resolveParticipantAdministrationPermissions(operationIds);
  return Boolean(
    permissions &&
    permissions.every((permission) => actionIntentIds.includes(permission.actionIntentId)),
  );
}

/** Technical actions support sessions and independent approvals; they do not themselves grant a management operation. */
export function participantRoleActionIntents(
  operationIds: readonly string[],
): readonly string[] | undefined {
  const permissions = resolveParticipantAdministrationPermissions(operationIds);
  if (!permissions) return undefined;
  const support = [
    onboardingActions.createSession,
    onboardingActions.deleteSession,
    onboardingActions.activateParticipant,
    onboardingActions.readParticipant,
    onboardingActions.readParticipants,
    onboardingActions.readApproval,
    onboardingActions.readApprovals,
    onboardingActions.readEffectiveAccess,
    onboardingActions.createApproval,
    onboardingActions.updateApproval,
    onboardingActions.approveRequest,
    foundationConfirmationAction,
  ];
  if (operationIds.includes(policySetDraftOperation.catalogOperationId)) {
    support.push(
      participantAdministrativeReadActions.policySets,
      participantAdministrativeReadActions.policySet,
    );
  }
  return [
    ...new Set([...support, ...permissions.map((permission) => permission.actionIntentId)]),
  ].sort();
}
