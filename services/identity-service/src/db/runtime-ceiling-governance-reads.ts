import type { PoolClient } from 'pg';
import { runtimeCeilingOperation } from '../../../../packages/security-kernel/src/runtime-ceiling-operation.js';
import { currentMutationCandidateSql } from './mutation-candidate-fence.js';

export interface RuntimeCeilingGovernanceCandidate {
  document: unknown;
  resourceId: string;
  makerPrincipalId: string;
  candidateState: string;
  candidateCurrent: boolean;
  candidateLive: boolean;
  approvalState: string | null;
  approvalLive: boolean | null;
  checkerPrincipalId: string | null;
}

/** Context selection only. Effect owners retain their authority and row fences. */
export async function readRuntimeCeilingGovernanceCandidate(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    digest?: Buffer;
    approvalId?: string;
    resourceId?: string;
  },
) {
  const result = await client.query<RuntimeCeilingGovernanceCandidate>(
    `select candidate.candidate_document as document,
       candidate.resource_id::text as "resourceId",
       candidate.maker_principal_id::text as "makerPrincipalId",
       candidate.state as "candidateState",
       ${currentMutationCandidateSql('candidate')} as "candidateCurrent",
       candidate.expires_at>clock_timestamp() as "candidateLive",
       approval.state as "approvalState",
       approval.expires_at>clock_timestamp() as "approvalLive",
       approval.checker_principal_id::text as "checkerPrincipalId"
     from control.mutation_candidate candidate
     join control.platform_context platform
       on platform.owner_participant_id=candidate.participant_id
       and platform.platform_context_id::text=candidate.candidate_document->>'platformContextId'
       and platform.state='ACTIVE'
     join control.participant owner on owner.participant_id=platform.owner_participant_id
       and owner.root_privacy_domain_id=candidate.privacy_domain_id
     left join control.approval_request approval
       on approval.participant_id=candidate.participant_id
       and approval.privacy_domain_id=candidate.privacy_domain_id
       and approval.subject_type='CONFIGURATION_CANDIDATE'
       and approval.subject_id=candidate.mutation_candidate_id
       and approval.subject_digest=candidate.candidate_digest
       and approval.subject_version=candidate.expected_revision
       and approval.action_intent_id=candidate.action_intent_id
       and approval.maker_principal_id=candidate.maker_principal_id
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
       and candidate.catalog_operation_id=$3 and candidate.action_intent_id=$4
       and candidate.resource_type=$5 and candidate.operation_class=$6
       and candidate.expected_revision=0
       and ($7::bytea is null or candidate.candidate_digest=$7)
       and ($8::uuid is null or approval.approval_request_id=$8)
       and ($9::uuid is null or candidate.resource_id=$9)`,
    [
      input.participantId,
      input.privacyDomainId,
      runtimeCeilingOperation.catalogOperationId,
      runtimeCeilingOperation.actionIntentId,
      runtimeCeilingOperation.resourceType,
      runtimeCeilingOperation.operationClass,
      input.digest ?? null,
      input.approvalId ?? null,
      input.resourceId ?? null,
    ],
  );
  return result.rowCount === 1 ? result.rows[0] : undefined;
}
