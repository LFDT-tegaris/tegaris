import type { PoolClient } from 'pg';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import type { PolicyAuthorizationRequest } from './policy-authorization.js';

/** Resolve the exact retained governance candidate, never a caller-supplied operation label. */
export async function isFoundationPolicyApprovalScope(
  client: PoolClient,
  participantId: string,
  principalId: string,
  input: PolicyAuthorizationRequest,
): Promise<boolean> {
  const create = input.actionIntentId === onboardingActions.createApproval;
  const decide = input.actionIntentId === onboardingActions.approveRequest;
  const read = input.actionIntentId === onboardingActions.readApproval;
  if (!create && !decide && !read) return false;
  if (
    create &&
    (input.resourceId !== principalId ||
      !input.approvalCandidateDigest ||
      !/^sha256:[0-9a-f]{64}$/u.test(input.approvalCandidateDigest))
  )
    return false;
  // Reading retained evidence must survive policy activation and candidate expiry.
  // This branch recognizes only a bound Platform foundation approval; it grants no write authority.
  if (read) {
    const retained = await client.query(
      `select 1 from control.approval_request approval
       join control.mutation_candidate candidate on candidate.participant_id=approval.participant_id
         and candidate.privacy_domain_id=approval.privacy_domain_id
         and approval.subject_type='CONFIGURATION_CANDIDATE'
         and approval.subject_id=candidate.mutation_candidate_id
         and approval.subject_digest=candidate.candidate_digest
         and approval.subject_version=candidate.expected_revision
         and approval.action_intent_id=candidate.action_intent_id
         and approval.maker_principal_id=candidate.maker_principal_id
       join control.foundation_policy policy on policy.participant_id=candidate.participant_id
         and policy.policy_id=candidate.resource_id and policy.state in ('ACTIVE','SUPERSEDED')
       join control.participant participant on participant.participant_id=policy.participant_id
         and participant.root_privacy_domain_id=candidate.privacy_domain_id
       where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
         and approval.approval_request_id::text=$3
         and candidate.catalog_operation_id=$4 and candidate.action_intent_id=$5
         and candidate.resource_type=$6 and candidate.operation_class='UPDATE'`,
      [
        participantId,
        input.privacyDomainId,
        input.resourceId,
        foundationPolicyAdministration.updateOperation,
        foundationPolicyAdministration.updateAction,
        foundationPolicyAdministration.resourceType,
      ],
    );
    return retained.rowCount === 1;
  }
  const rows = await client.query(
    `select 1 from control.mutation_candidate candidate
     join control.foundation_policy policy on policy.participant_id=candidate.participant_id
       and policy.policy_id=candidate.resource_id and policy.state='ACTIVE'
       and candidate.expected_revision::text=policy.document->>'revision'
     left join control.approval_request approval on approval.participant_id=candidate.participant_id
       and approval.privacy_domain_id=candidate.privacy_domain_id
       and approval.subject_type='CONFIGURATION_CANDIDATE'
       and approval.subject_id=candidate.mutation_candidate_id
       and approval.subject_digest=candidate.candidate_digest
       and approval.action_intent_id=candidate.action_intent_id
       and approval.maker_principal_id=candidate.maker_principal_id
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
       and candidate.catalog_operation_id=$3 and candidate.action_intent_id=$4
       and candidate.resource_type=$5 and candidate.operation_class='UPDATE'
       and candidate.created_at>=policy.activated_at and candidate.expires_at>clock_timestamp()
       and ${currentMutationCandidateSql('candidate')}
       and (($6::boolean and candidate.maker_principal_id=$7::uuid and candidate.candidate_digest=$8
             and candidate.state in ('PROPOSED','APPROVAL_REQUESTED'))
         or (not $6::boolean and approval.approval_request_id::text=$9
             and approval.state in ('OPEN','APPROVED') and approval.expires_at>clock_timestamp()
             and candidate.state in ('APPROVAL_REQUESTED','APPROVED')
             and (not $10::boolean or (candidate.maker_principal_id<>$7::uuid
               and (approval.checker_principal_id is null or approval.checker_principal_id=$7::uuid)))))`,
    [
      participantId,
      input.privacyDomainId,
      foundationPolicyAdministration.updateOperation,
      foundationPolicyAdministration.updateAction,
      foundationPolicyAdministration.resourceType,
      create,
      principalId,
      create ? Buffer.from(input.approvalCandidateDigest!.slice(7), 'hex') : null,
      input.resourceId,
      decide,
    ],
  );
  return rows.rowCount === 1;
}
