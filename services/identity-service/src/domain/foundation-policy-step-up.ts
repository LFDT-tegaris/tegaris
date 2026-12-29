import type { PoolClient } from 'pg';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import type { PolicyAuthorizationRequest } from './policy-authorization.js';

/** Resolve a challenge only to the maker's exact, independently approved current policy update. */
export async function isFoundationPolicyUpdateStepUp(
  client: PoolClient,
  participantId: string,
  principalId: string,
  input: PolicyAuthorizationRequest,
): Promise<boolean> {
  if (
    input.catalogOperationId !== undefined ||
    input.actionIntentId !== foundationPolicyAdministration.updateAction ||
    !input.stepUpCandidateDigest ||
    !/^sha256:[0-9a-f]{64}$/u.test(input.stepUpCandidateDigest)
  )
    return false;
  const result = await client.query(
    `select 1 from control.mutation_candidate candidate
     join control.foundation_policy policy on policy.participant_id=candidate.participant_id
       and policy.policy_id=candidate.resource_id and policy.state='ACTIVE'
       and candidate.expected_revision::text=policy.document->>'revision'
     join control.approval_request approval on approval.participant_id=candidate.participant_id
       and approval.privacy_domain_id=candidate.privacy_domain_id
       and approval.subject_type='CONFIGURATION_CANDIDATE'
       and approval.subject_id=candidate.mutation_candidate_id
       and approval.subject_digest=candidate.candidate_digest
       and approval.subject_version=candidate.expected_revision
       and approval.action_intent_id=candidate.action_intent_id
       and approval.maker_principal_id=candidate.maker_principal_id
       and approval.state='APPROVED' and approval.expires_at>clock_timestamp()
     join control.approval_decision_record decision on decision.participant_id=approval.participant_id
       and decision.privacy_domain_id=approval.privacy_domain_id
       and decision.approval_request_id=approval.approval_request_id
       and decision.candidate_digest=approval.subject_digest
       and decision.aggregate_version=approval.subject_version and decision.decision='APPROVE'
       and decision.approver_principal_id<>candidate.maker_principal_id
       and (approval.checker_principal_id is null or approval.checker_principal_id=decision.approver_principal_id)
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
       and candidate.maker_principal_id=$3 and candidate.resource_id=$4
       and candidate.candidate_digest=$5 and candidate.action_intent_id=$6
       and candidate.catalog_operation_id=$7 and candidate.resource_type=$8
       and candidate.operation_class='UPDATE' and candidate.state='APPROVED'
       and candidate.created_at>=policy.activated_at and candidate.expires_at>clock_timestamp()
       and ${currentMutationCandidateSql('candidate')}`,
    [
      participantId,
      input.privacyDomainId,
      principalId,
      input.resourceId,
      Buffer.from(input.stepUpCandidateDigest.slice(7), 'hex'),
      foundationPolicyAdministration.updateAction,
      foundationPolicyAdministration.updateOperation,
      foundationPolicyAdministration.resourceType,
    ],
  );
  return result.rowCount === 1;
}
