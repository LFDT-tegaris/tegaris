import { onboardingOperations } from '../../../../../packages/security-kernel/src/onboarding-identifiers';
import { policySetDraftOperation } from '../../../../../packages/security-kernel/src/configuration-operations';

export const participantPermissionChoices = [
  [onboardingOperations.createInvitation, 'Invite users'],
  [onboardingOperations.resendInvitation, 'Resend invitations'],
  [onboardingOperations.revokeInvitation, 'Revoke invitations'],
  [onboardingOperations.removeMembership, 'Remove users'],
  [onboardingOperations.createRole, 'Create roles'],
  [onboardingOperations.archiveRole, 'Archive roles'],
  [onboardingOperations.createAssignment, 'Assign roles'],
  [onboardingOperations.revokeAssignment, 'Remove role assignments'],
  [onboardingOperations.narrowAssignmentScope, 'Narrow Runtime assignment scope'],
  [policySetDraftOperation.catalogOperationId, 'Create policy drafts'],
] as const;

export function participantPermissionLabel(id: string): string {
  return participantPermissionChoices.find(([operation]) => operation === id)?.[1] ?? id;
}
