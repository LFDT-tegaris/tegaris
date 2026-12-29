import type { ApprovalFamily } from '../approval-families.js';

/** Family is a server-validated enum; the parameter index belongs to the query
 * owner. Row visibility and cursor/filter predicates remain outside this clause. */
export function approvalFamilySubjectSql(family: ApprovalFamily, operationParameter: number) {
  if (!Number.isSafeInteger(operationParameter) || operationParameter < 1)
    throw new Error('Invalid approval parameter');
  const configuration = `(request.subject_type='CONFIGURATION_CANDIDATE' and exists (
    select 1 from control.mutation_candidate candidate
     where candidate.participant_id=request.participant_id and candidate.privacy_domain_id=request.privacy_domain_id
       and candidate.mutation_candidate_id=request.subject_id and candidate.candidate_digest=request.subject_digest
       and candidate.catalog_operation_id=any($${operationParameter}::text[])))`;
  if (family !== 'rpc-envelope') return configuration;
  return `(${configuration} or (request.subject_type='AUTHORITY_ENVELOPE'
    and request.action_intent_id='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1' and request.subject_version=1
    and exists(select 1 from control.identity_envelope_proposal proposal
      where proposal.participant_id=request.participant_id and proposal.privacy_domain_id=request.privacy_domain_id
        and proposal.submission_approval_id=request.approval_request_id and proposal.envelope_id=request.subject_id
        and proposal.proposal_digest=request.subject_digest and proposal.maker_principal_id=request.maker_principal_id)))`;
}
