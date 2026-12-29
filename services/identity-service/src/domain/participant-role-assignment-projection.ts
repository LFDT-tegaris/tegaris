import { assignmentCreateCandidate } from '../../../participant-service/src/contracts/assignment.js';
import {
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';
import type { ParticipantRoleAssignmentAuthority } from './participant-role-assignment-authority.js';

/** The exact assignment approved by the checker is derived from the signed scope. */
export function projectParticipantRoleAssignment(
  artifact: ParticipantRoleAssignmentAuthority,
  scopeDigest: string,
) {
  return assignmentCreateCandidate.parse({
    id: artifact.assignmentId,
    assignmentId: artifact.assignmentId,
    participantId: artifact.participantId,
    principalId: artifact.principalId,
    roleId: `urn:openpc:role:${artifact.roleId}`,
    authorityEnvelopeId: artifact.envelopeId,
    scopeDigest,
    state: 'ACTIVE',
    delegationEpoch: '0',
    privacyDomainIds: [artifact.privacyDomainId],
    actionIntentIds: artifact.actionIntentIds,
    capabilityIds: [],
    resourceIds: [initialParticipantAdministrationScope(artifact.participantId)],
    riskClasses: [...initialParticipantAdministrationRiskClasses],
    validFrom: new Date(artifact.validFromMs).toISOString(),
    validUntil: new Date(artifact.validUntilMs).toISOString(),
    makerCheckerRequired: true,
    stepUpRequired: true,
    onwardDelegationDepth: 0,
  });
}
