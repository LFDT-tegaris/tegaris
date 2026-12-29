import {
  ExplorerWalletReadScope,
  type ParticipantIdentityReadScope,
} from '../identity-route-helpers.js';
import type { PoolClient } from 'pg';
import {
  participantAdministrationModel,
  participantSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';
import type { FoundationPolicyRequest } from './foundation-policy-decision.js';
import type { PolicyAuthorizationContext } from './policy-authorization.js';
import { initialParticipantAdministrationScope } from './initial-participant-authority.js';
import { onboardingOperations } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

/** The caller must first verify the selected assignment's complete signed grant. */
export async function participantRolePermitsPolicyRequest(
  client: PoolClient,
  authority: Pick<
    PolicyAuthorizationContext,
    'participantId' | 'principalId' | 'assignmentId' | 'authorityEnvelopeId'
  >,
  request: FoundationPolicyRequest,
  participantReadScope?: ParticipantIdentityReadScope,
): Promise<boolean> {
  if (
    request.kind === 'READ_OR_SESSION' &&
    (!participantReadScope || participantReadScope === 'SELF')
  )
    return true;
  const walletOperations = {
    [ExplorerWalletReadScope.Manage]: [
      'ID-OP-WALLET-BINDING-CREATE',
      'ID-OP-WALLET-BINDING-REVOKE',
    ],
    [ExplorerWalletReadScope.Issue]: ['ID-OP-WALLET-BINDING-CREATE'],
    [ExplorerWalletReadScope.Cancel]: ['ID-OP-WALLET-BINDING-REVOKE'],
  } as const;
  const walletScope =
    participantReadScope && Object.hasOwn(walletOperations, participantReadScope)
      ? walletOperations[participantReadScope as keyof typeof walletOperations]
      : undefined;
  const operations =
    request.kind === 'READ_OR_SESSION'
      ? (walletScope ??
        (participantReadScope === 'ROLES'
          ? [
              onboardingOperations.createRole,
              onboardingOperations.archiveRole,
              onboardingOperations.createAssignment,
              onboardingOperations.revokeAssignment,
              onboardingOperations.createInvitation,
            ]
          : participantReadScope === 'ASSIGNMENTS'
            ? [onboardingOperations.createAssignment, onboardingOperations.revokeAssignment]
            : participantReadScope === 'MEMBERS'
              ? [
                  onboardingOperations.createInvitation,
                  onboardingOperations.resendInvitation,
                  onboardingOperations.revokeInvitation,
                  onboardingOperations.removeMembership,
                  onboardingOperations.createAssignment,
                  onboardingOperations.revokeAssignment,
                ]
              : []))
      : [request.kind === 'MUTATION' ? request.catalogOperationId : request.candidateOperationId];
  const result = await client.query(
    `select 1 from control.assignment a
     join control.authority_envelope e on e.participant_id=a.participant_id and e.authority_envelope_id=a.authority_envelope_id
     join control.authority_role role on role.participant_id=a.participant_id and role.role_id=a.role_id and role.state='ACTIVE'
     where a.participant_id=$1 and a.principal_id=$2 and a.assignment_id=$3 and a.authority_envelope_id=$4
       and a.state='ACTIVE' and e.state='ACTIVE' and a.authority_group_id is null
       and (exists (
         select 1 from control.participant_bootstrap_custody custody
         join control.participant_administration_root root on root.participant_id=custody.participant_id
           and root.mandate_id=custody.mandate_id
         where custody.participant_id=a.participant_id and custody.mandate_id=a.bootstrap_mandate_id
           and e.bootstrap_mandate_id=custody.mandate_id and custody.state='ACCEPTED'
           and custody.candidate->'secondAdministrator' is not null
           and root.document->>'administratorClass'=$6 and root.document->>'administrationModel'=$7
           and $8=any(a.resource_ids) and $8=any(e.resource_ids)
       ) or (role.permission_operation_ids && $5::text[] and (
         exists (select 1 from control.participant_role_grant grant_record
           where grant_record.participant_id=a.participant_id and grant_record.envelope_id=e.authority_envelope_id
             and grant_record.assignment_id=a.assignment_id and grant_record.document->>'schemaVersion'='2'
             and grant_record.document->'permissionOperationIds' ?| $5::text[])
         or exists (select 1 from control.participant_role_assignment_authority grant_record
           where grant_record.participant_id=a.participant_id and grant_record.envelope_id=e.authority_envelope_id
             and grant_record.assignment_id=a.assignment_id and grant_record.document->>'schemaVersion'='2'
             and grant_record.document->'permissionOperationIds' ?| $5::text[])
       )))`,
    [
      authority.participantId,
      authority.principalId,
      authority.assignmentId,
      authority.authorityEnvelopeId,
      operations,
      participantSuperAdminAuthority,
      participantAdministrationModel,
      initialParticipantAdministrationScope(authority.participantId),
    ],
  );
  return result.rowCount === 1;
}
