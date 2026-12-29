import { participantMutationOperations } from '../../../packages/security-kernel/src/participant-mutation-operations.js';
import {
  moduleRegistrationOperation,
  moduleLifecycleOperations,
} from '../../../packages/security-kernel/src/module-mutation-operations.js';
import { onboardingOperations } from '../../../packages/security-kernel/src/onboarding-identifiers.js';

export const approvalFamilies = [
  'role',
  'grant',
  'invitation',
  'principal',
  'module',
  'rpc-envelope',
] as const;
export type ApprovalFamily = (typeof approvalFamilies)[number];
export const approvalFamilyOperations: Record<ApprovalFamily, readonly string[]> = {
  'rpc-envelope': participantMutationOperations
    .filter((operation) => operation.catalogOperationId.startsWith('ID-OP-ENVELOPE-'))
    .map((operation) => operation.catalogOperationId),
  'module': [
    moduleRegistrationOperation.catalogOperationId,
    ...moduleLifecycleOperations.map((operation) => operation.catalogOperationId),
  ],
  'role': [onboardingOperations.createRole, onboardingOperations.archiveRole],
  'grant': [
    onboardingOperations.createAssignment,
    onboardingOperations.revokeAssignment,
    onboardingOperations.narrowAssignmentScope,
    onboardingOperations.issueDelegation,
    onboardingOperations.revokeDelegation,
  ],
  'invitation': [
    onboardingOperations.createInvitation,
    onboardingOperations.resendInvitation,
    onboardingOperations.revokeInvitation,
  ],
  'principal': [
    onboardingOperations.provisionPrincipal,
    onboardingOperations.activatePrincipal,
    onboardingOperations.suspendPrincipal,
    onboardingOperations.removeMembership,
  ],
};
