import type { PoolClient } from 'pg';
import {
  approvalResumePurposeSchema,
  foundationReviewRenewal,
  type ApprovalResumePurpose,
  type FoundationReviewContext,
} from '@openpc/security-kernel';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { readActiveFoundationPolicy } from '../domain/foundation-policy-store.js';
import { evaluateFoundationPolicy } from '../domain/foundation-policy-decision.js';
import { currentMutationCandidateSql } from './mutation-candidate-fence.js';
import {
  onboardingActions,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

interface Scope {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly principalId: string;
  readonly authorityEnvelopeId: string;
  readonly trustKeyFile: string;
}

/** Discover only the stored business operation for grant selection. The exact
 * renewal purpose and signed current policy are checked after selecting a grant. */
export async function readFoundationReviewRenewalOperation(
  client: PoolClient,
  scope: Pick<Scope, 'participantId' | 'privacyDomainId' | 'principalId'>,
  approvalId: string,
  replayPurpose?: ApprovalResumePurpose,
) {
  const rows = await client.query<{
    actionIntentId: string;
    catalogOperationId: string;
    resourceType: string;
    operationClass: string;
    resourceId: string;
  }>(
    `select c.action_intent_id as "actionIntentId",c.catalog_operation_id as "catalogOperationId",
       c.resource_type as "resourceType",c.operation_class as "operationClass",c.resource_id::text as "resourceId"
     from control.approval_request a join control.mutation_candidate c
       on c.participant_id=a.participant_id and c.privacy_domain_id=a.privacy_domain_id
       and a.subject_type='CONFIGURATION_CANDIDATE' and a.subject_id=c.mutation_candidate_id
       and a.subject_digest=c.candidate_digest and a.subject_version=c.expected_revision
       and a.action_intent_id=c.action_intent_id and a.maker_principal_id=c.maker_principal_id
     where a.participant_id=$1 and a.privacy_domain_id=$2 and a.approval_request_id=$3
       and c.maker_principal_id=$4 and c.catalog_operation_id=$5 and c.action_intent_id=$6
       and c.resource_type='principal' and c.operation_class='CREATE'
       and c.state in ('APPROVAL_REQUESTED','APPROVED') and c.consumed_operation_id is null
       and exists(select 1 from control.authority_envelope e join control.foundation_policy f
         on f.document->>'platformContextId'=e.platform_context_id::text and f.state='ACTIVE'
         where e.participant_id=c.participant_id and e.authority_envelope_id=c.maker_authority_envelope_id
           and c.created_at<f.activated_at)
       and (${currentMutationCandidateSql('c')} or exists(
         select 1 from control.mutation_candidate successor
         join control.idempotency_record committed on committed.participant_id=successor.participant_id
          and committed.privacy_domain_id=successor.privacy_domain_id
          and committed.operation_id=successor.resume_operation_id and committed.terminal_state='COMMITTED'
         where successor.predecessor_candidate_id=c.mutation_candidate_id
          and successor.predecessor_approval_id=a.approval_request_id
          and successor.resume_request=$7::jsonb
          and committed.input_digest=sha256(convert_to(openpc.signing_canonical_json($7::jsonb),'UTF8'))))`,
    [
      scope.participantId,
      scope.privacyDomainId,
      approvalId,
      scope.principalId,
      onboardingOperations.createAssignment,
      onboardingActions.createMember,
      replayPurpose ?? null,
    ],
  );
  return rows.rowCount === 1 ? rows.rows[0] : undefined;
}

/** Owner-derived purpose only. This read grants no mutation authority, reserves
 * no attempt and does not replace the committing no-effect/authority fences. */
export async function readFoundationReviewRenewalPurpose(
  client: PoolClient,
  scope: Scope,
  approvalId: string,
) {
  const foundation = await readActiveFoundationPolicy(client, {
    participantId: scope.participantId,
    envelopeId: scope.authorityEnvelopeId,
    trustKeyFile: scope.trustKeyFile,
  });
  const rows = await client.query<{
    candidateId: string;
    attempt: string;
    candidateDigest: string;
    candidate: unknown;
    resourceId: string;
    expectedRevision: string;
    approvalRevision: string;
    actionDigest: string;
    actionIntentId: string;
    catalogOperationId: string;
    resourceType: string;
    operationClass: string;
    createdAt: Date;
  }>(
    `select c.mutation_candidate_id::text as "candidateId", c.attempt::text as attempt,
       'sha256:'||encode(c.candidate_digest,'hex') as "candidateDigest",
       c.candidate_document as candidate,c.resource_id::text as "resourceId",
       c.expected_revision::text as "expectedRevision",a.row_version::text as "approvalRevision",
       'sha256:'||encode(i.semantic_digest,'hex') as "actionDigest",
       c.action_intent_id as "actionIntentId",c.catalog_operation_id as "catalogOperationId",
       c.resource_type as "resourceType",c.operation_class as "operationClass",c.created_at as "createdAt"
     from control.approval_request a join control.mutation_candidate c
       on c.participant_id=a.participant_id and c.privacy_domain_id=a.privacy_domain_id
       and a.subject_type='CONFIGURATION_CANDIDATE' and a.subject_id=c.mutation_candidate_id
       and a.subject_digest=c.candidate_digest and a.subject_version=c.expected_revision
       and a.action_intent_id=c.action_intent_id and a.maker_principal_id=c.maker_principal_id
     join control.action_intent i on i.action_intent_id=$6
     where a.participant_id=$1 and a.privacy_domain_id=$2 and a.approval_request_id=$3
       and c.maker_principal_id=$4 and c.catalog_operation_id=$5
       and c.action_intent_id=$7 and c.resource_type='principal' and c.operation_class='CREATE'
       and c.state in ('APPROVAL_REQUESTED','APPROVED') and a.state in ('OPEN','APPROVED','EXPIRED')
       and c.consumed_operation_id is null and ${currentMutationCandidateSql('c')}
       and c.created_at < (select activated_at from control.foundation_policy where policy_id=$8)
       and c.candidate_document->>'assignmentId'=c.resource_id::text
       and c.candidate_document->>'id'=c.resource_id::text
       and c.candidate_document->>'participantId'=c.participant_id::text
       and c.expected_revision=0
       and (c.candidate_document->>'validUntil')::timestamptz>clock_timestamp()
       and not exists(select 1 from control.assignment g
         where g.participant_id=c.participant_id and g.assignment_id=c.resource_id)`,
    [
      scope.participantId,
      scope.privacyDomainId,
      approvalId,
      scope.principalId,
      onboardingOperations.createAssignment,
      onboardingActions.updateApproval,
      onboardingActions.createMember,
      foundation.policyId,
    ],
  );
  const row = rows.rows[0];
  if (
    rows.rowCount !== 1 ||
    !row ||
    canonicalAuthorizationDigest(row.candidate) !== row.candidateDigest
  )
    return undefined;
  if (
    evaluateFoundationPolicy(
      foundation.policy,
      {
        kind: 'APPROVAL',
        actionIntentId: onboardingActions.updateApproval,
        candidateActionIntentId: row.actionIntentId,
        candidateOperationId: row.catalogOperationId,
      },
      Date.now(),
    ).decision !== 'ALLOW'
  )
    return undefined;
  const context: FoundationReviewContext = {
    schemaVersion: foundationReviewRenewal.schemaVersion,
    cause: foundationReviewRenewal.cause,
    foundationPolicyId: foundation.policyId,
    foundationPolicyRevision: String(foundation.policy.revision),
    foundationPolicyDigest: 'sha256:' + foundation.digest.toString('hex'),
  };
  const request = approvalResumePurposeSchema.parse({
    command: 'RESUME',
    actionIntentId: onboardingActions.updateApproval,
    actionIntentDigest: row.actionDigest,
    expectedRevision: row.approvalRevision,
    predecessorCandidateId: row.candidateId,
    expectedAttempt: row.attempt,
    candidateDigest: row.candidateDigest,
    reason: foundationReviewRenewal.reason,
    approvalRequestId: 'urn:openpc:resource:' + approvalId,
    foundationReview: context,
  });
  return { ...row, request, requestDigest: canonicalAuthorizationDigest(request) };
}

/** Compare every byte-bearing purpose field, including current Foundation pins.
 * Callers must separately establish current business and approval-update grants. */
export async function matchFoundationReviewRenewalPurpose(
  client: PoolClient,
  scope: Scope,
  approvalId: string,
  purpose: ApprovalResumePurpose,
) {
  const selected = await readFoundationReviewRenewalPurpose(client, scope, approvalId);
  if (selected && selected.requestDigest === canonicalAuthorizationDigest(purpose)) return selected;
  // Exact committed renewal replay is observation of an existing result, never
  // admission of a new attempt. Current grant and Foundation policy still apply.
  const foundation = await readActiveFoundationPolicy(client, {
    participantId: scope.participantId,
    envelopeId: scope.authorityEnvelopeId,
    trustKeyFile: scope.trustKeyFile,
  });
  const replay = await readCommittedFoundationRenewal(client, scope, approvalId, purpose);
  if (
    !replay ||
    evaluateFoundationPolicy(
      foundation.policy,
      {
        kind: 'APPROVAL',
        actionIntentId: onboardingActions.updateApproval,
        candidateActionIntentId: replay.actionIntentId,
        candidateOperationId: replay.catalogOperationId,
      },
      Date.now(),
    ).decision !== 'ALLOW'
  )
    return undefined;
  return { ...replay, requestDigest: canonicalAuthorizationDigest(purpose) };
}

/** Immutable lineage + committed reservation prove this exact renewal already
 * happened. No live proof is needed to read that outcome; no new write is allowed. */
export async function readCommittedFoundationRenewal(
  client: PoolClient,
  scope: Pick<Scope, 'participantId' | 'privacyDomainId' | 'principalId'>,
  approvalId: string,
  purpose: ApprovalResumePurpose,
) {
  const result = await client.query<{
    actionIntentId: string;
    catalogOperationId: string;
    createdAt: Date;
    operationId: string;
  }>(
    `select parent.action_intent_id as "actionIntentId",parent.catalog_operation_id as "catalogOperationId",
      parent.created_at as "createdAt",committed.operation_id::text as "operationId"
    from control.mutation_candidate child
    join control.mutation_candidate parent on parent.mutation_candidate_id=child.predecessor_candidate_id
    join control.approval_request prior on prior.approval_request_id=child.predecessor_approval_id
    join control.approval_request next on next.participant_id=child.participant_id
      and next.privacy_domain_id=child.privacy_domain_id and next.subject_type='CONFIGURATION_CANDIDATE'
      and next.subject_id=child.mutation_candidate_id and next.subject_digest=child.candidate_digest
      and next.subject_version=child.expected_revision and next.action_intent_id=child.action_intent_id
      and next.maker_principal_id=child.maker_principal_id
      and next.checker_principal_id is not distinct from prior.checker_principal_id
    join control.idempotency_record committed on committed.participant_id=child.participant_id
      and committed.privacy_domain_id=child.privacy_domain_id and committed.operation_id=child.resume_operation_id
      and committed.principal_id=child.maker_principal_id and committed.terminal_state='COMMITTED'
      and committed.action_intent_id=$6 and committed.catalog_operation_id='LEGACY'
      and committed.input_digest=sha256(convert_to(openpc.signing_canonical_json($5::jsonb),'UTF8'))
      and committed.result_payload->>'resourceRef'='urn:openpc:resource:'||next.approval_request_id::text
    where child.participant_id=$1 and child.privacy_domain_id=$2 and child.maker_principal_id=$3
      and child.predecessor_approval_id=$4 and child.resume_request=$5::jsonb
      and child.resume_request ? 'foundationReview'
      and parent.catalog_operation_id=$7 and parent.action_intent_id=$8
      and parent.resource_type='principal' and parent.operation_class='CREATE'
      and child.attempt=parent.attempt+1 and child.candidate_digest=parent.candidate_digest
      and child.candidate_document=parent.candidate_document and child.resource_id=parent.resource_id
      and child.idempotency_key=parent.idempotency_key`,
    [
      scope.participantId,
      scope.privacyDomainId,
      scope.principalId,
      approvalId,
      purpose,
      onboardingActions.updateApproval,
      onboardingOperations.createAssignment,
      onboardingActions.createMember,
    ],
  );
  return result.rowCount === 1 ? result.rows[0] : undefined;
}
