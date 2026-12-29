import type { PoolClient } from 'pg';
import { onboardingOperations } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

export async function readBootstrapProposalCandidates(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    search: string;
    after?: string;
    limit: number;
    approvalsOnly?: boolean;
    principalId: string;
  },
) {
  return (
    await client.query<{
      id: string;
      participantId: string;
      displayName: string;
      candidateDigest: string;
      state: string;
      relationship: 'MAKER' | 'CHECKER' | 'OBSERVER';
      approvalRequestId: string | null;
      approvalState: string | null;
    }>(
      `select candidate.mutation_candidate_id::text id,candidate.resource_id::text "participantId",
      coalesce(candidate.candidate_document->>'displayName',origin.name,candidate.resource_id::text) "displayName",
      'sha256:'||encode(candidate.candidate_digest,'hex') "candidateDigest",case when candidate.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED') and candidate.expires_at<=clock_timestamp() then 'EXPIRED' else candidate.state::text end state,
      approval.approval_request_id::text "approvalRequestId",approval.state::text "approvalState",
      case when candidate.maker_principal_id=$9 then 'MAKER' when approval.checker_principal_id=$9 then 'CHECKER' else 'OBSERVER' end relationship
    from control.mutation_candidate candidate
    left join control.approval_request approval on approval.participant_id=candidate.participant_id
      and approval.privacy_domain_id=candidate.privacy_domain_id and approval.subject_type='CONFIGURATION_CANDIDATE'
      and approval.subject_id=candidate.mutation_candidate_id and approval.subject_digest=candidate.candidate_digest
    left join lateral (select original.candidate_document->>'displayName' name
      from control.mutation_candidate original where original.participant_id=candidate.participant_id
        and original.privacy_domain_id=candidate.privacy_domain_id and original.resource_id=candidate.resource_id
        and original.catalog_operation_id=$8 and original.state='CONSUMED'
      order by original.created_at desc limit 1) origin on true
    where candidate.participant_id=$1 and candidate.privacy_domain_id=$2 and candidate.catalog_operation_id=any($3::text[])
      and ($7::boolean or candidate.catalog_operation_id=$8)
      and ($4::uuid is null or candidate.mutation_candidate_id>$4)
      and (strpos(lower(coalesce(candidate.candidate_document->>'displayName',origin.name,candidate.resource_id::text)),lower($5))>0 or strpos(candidate.resource_id::text,lower($5))>0)
      and (not $7::boolean or (approval.approval_request_id is not null and approval.checker_principal_id=$9))
    order by candidate.mutation_candidate_id limit $6`,
      [
        input.participantId,
        input.privacyDomainId,
        [
          onboardingOperations.createParticipant,
          onboardingOperations.rotateInitialAdministrator,
          onboardingOperations.revokeInitialAdministrator,
        ],
        input.after ?? null,
        input.search,
        input.limit + 1,
        input.approvalsOnly ?? false,
        onboardingOperations.createParticipant,
        input.principalId,
      ],
    )
  ).rows;
}
