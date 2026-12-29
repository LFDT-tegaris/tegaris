import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import {
  readFoundationReviewRenewalPurpose,
  matchFoundationReviewRenewalPurpose,
} from '../db/foundation-review-renewal.js';
import { participantEnvelopePolicySubject } from '../db/participant-envelope-policy-subject.js';
import type { PoolClient } from 'pg';
import { readSetupSessionRenewalCandidate } from '../db/setup-approval-renewal-reads.js';
import {
  readPolicyVersionApprovalByDigest,
  readPolicyVersionApprovalByRequest,
  policyVersionApprovalOperation,
} from '../db/policy-version-approval-reads.js';

import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import {
  evaluateFoundationPolicy,
  type FoundationPolicyRequest,
} from './foundation-policy-decision.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import { IdentityKernelError } from './identity-errors.js';
import type {
  PolicyAuthorizationContext,
  PolicyAuthorizationRequest,
} from './policy-authorization.js';

const denied = () => new IdentityKernelError('PC-AUTH-0002');
type Candidate = { action_intent_id: string; catalog_operation_id: string; created_at: Date };

/** Resolve a mutation-specific authenticator challenge to the maker's current reviewed candidate. */
async function stepUpMutationCandidate(
  client: PoolClient,
  input: PolicyAuthorizationRequest,
  authority: PolicyAuthorizationContext,
  activatedAt: Date,
): Promise<Candidate> {
  const digest = input.stepUpCandidateDigest;
  if (!digest || !/^sha256:[0-9a-f]{64}$/u.test(digest)) throw denied();
  const rows = await client.query<Candidate>(
    `select candidate.action_intent_id,candidate.catalog_operation_id,candidate.created_at
     from control.mutation_candidate candidate
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
       and candidate.maker_principal_id=$3 and candidate.action_intent_id=$4
       and candidate.resource_id=$5 and candidate.candidate_digest=$6
       and candidate.created_at >= $7 and candidate.expires_at>clock_timestamp()
       and candidate.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED')
       and candidate.maker_assignment_id=$8 and candidate.maker_assignment_row_version=$9
       and candidate.maker_authority_envelope_id=$10 and candidate.maker_authority_epoch=$11
       and ${currentMutationCandidateSql('candidate')}`,
    [
      authority.participantId,
      input.privacyDomainId,
      authority.principalId,
      input.actionIntentId,
      input.resourceId,
      Buffer.from(digest.slice(7), 'hex'),
      activatedAt,
      authority.assignmentId,
      authority.assignmentRowVersion,
      authority.authorityEnvelopeId,
      authority.authorityEpoch,
    ],
  );
  if (rows.rowCount !== 1 || !rows.rows[0]) throw denied();
  return rows.rows[0];
}

/** Resolve approval purpose from the retained candidate, never from the caller. */
async function approvalCandidate(
  client: PoolClient,
  input: PolicyAuthorizationRequest,
  authority: PolicyAuthorizationContext,
  activatedAt: Date,
  trustKeyFile: string,
): Promise<Candidate> {
  if (
    input.actionIntentId === onboardingActions.updateApproval &&
    (input.approvalResume?.foundationReview || input.stepUpCandidateDigest)
  ) {
    const scope = {
      participantId: authority.participantId,
      privacyDomainId: input.privacyDomainId,
      principalId: authority.principalId,
      authorityEnvelopeId: authority.authorityEnvelopeId,
      trustKeyFile,
    };
    const selected = input.approvalResume?.foundationReview
      ? await matchFoundationReviewRenewalPurpose(
          client,
          scope,
          input.resourceId,
          input.approvalResume,
        )
      : await readFoundationReviewRenewalPurpose(client, scope, input.resourceId);
    if (input.approvalResume?.foundationReview && !selected) throw denied();
    if (selected) {
      if (
        !input.approvalResume?.foundationReview &&
        selected.requestDigest !== input.stepUpCandidateDigest
      )
        throw denied();
      // Authorization to request a NEW review only. Execution of the old approval
      // never takes this branch and retains its current-Foundation fence.
      return {
        action_intent_id: selected.actionIntentId,
        catalog_operation_id: selected.catalogOperationId,
        created_at: selected.createdAt,
      };
    }
    // Other continuation families retain their original purpose checks below.
  }
  if (input.actionIntentId === 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1' && input.approvalResume) {
    const renewal = await readSetupSessionRenewalCandidate(
      client,
      authority,
      input.privacyDomainId,
      input.resourceId,
      input.approvalResume,
      activatedAt,
    );
    if (renewal) return renewal;
  }
  let rows;
  if (input.approvalCandidateDigest) {
    rows = await client.query<Candidate>(
      `select candidate.action_intent_id,candidate.catalog_operation_id,candidate.created_at
       from control.mutation_candidate candidate
       where candidate.participant_id=$1 and candidate.privacy_domain_id=$2 and candidate.maker_principal_id=$3
        and candidate.candidate_digest=$4 and candidate.state in ('PROPOSED','APPROVAL_REQUESTED')
        and candidate.expires_at>clock_timestamp() and ${currentMutationCandidateSql('candidate')}`,
      [
        authority.participantId,
        input.privacyDomainId,
        authority.principalId,
        Buffer.from(input.approvalCandidateDigest.slice(7), 'hex'),
      ],
    );
  } else {
    rows = await client.query<Candidate>(
      `select candidate.action_intent_id,candidate.catalog_operation_id,candidate.created_at
       from control.approval_request approval join control.mutation_candidate candidate
        on candidate.participant_id=approval.participant_id and candidate.privacy_domain_id=approval.privacy_domain_id
        and candidate.mutation_candidate_id=approval.subject_id and candidate.candidate_digest=approval.subject_digest
        and candidate.action_intent_id=approval.action_intent_id
       where approval.participant_id=$1 and approval.privacy_domain_id=$2 and approval.approval_request_id=$3
        and approval.subject_type='CONFIGURATION_CANDIDATE' and approval.state in ('OPEN','APPROVED')
        and approval.created_at >= $4 and candidate.expires_at>clock_timestamp()
        and ${currentMutationCandidateSql('candidate')}`,
      [authority.participantId, input.privacyDomainId, input.resourceId, activatedAt],
    );
  }
  if (rows.rowCount === 0) {
    const envelope = await participantEnvelopePolicySubject(
      client,
      authority.participantId,
      authority.principalId,
      input,
    );
    if (envelope && envelope.createdAt >= activatedAt)
      return {
        action_intent_id: envelope.actionIntentId,
        catalog_operation_id: envelope.catalogOperationId,
        created_at: envelope.createdAt,
      };
    const scope = {
      participantId: authority.participantId,
      privacyDomainId: input.privacyDomainId,
    };
    const version = input.approvalCandidateDigest
      ? await readPolicyVersionApprovalByDigest(
          client,
          scope,
          Buffer.from(input.approvalCandidateDigest.slice(7), 'hex'),
          authority.principalId,
        )
      : await readPolicyVersionApprovalByRequest(client, scope, input.resourceId);
    if (version && version.createdAt >= activatedAt) {
      const operation = policyVersionApprovalOperation(version);
      return {
        action_intent_id: operation.actionIntentId,
        catalog_operation_id: operation.catalogOperationId,
        created_at: version.createdAt,
      };
    }
  }
  if (rows.rowCount !== 1 || !rows.rows[0] || rows.rows[0].created_at < activatedAt) throw denied();
  return rows.rows[0];
}

/** Caller first establishes the actual live grant. Policy can only narrow it. */
export async function authorizeFoundationPolicy(
  client: PoolClient,
  input: PolicyAuthorizationRequest,
  authority: PolicyAuthorizationContext,
  trustKeyFile: string,
): Promise<{ digest: string; facts: 'NOT_REQUIRED'; request: FoundationPolicyRequest }> {
  const current = await readActiveFoundationPolicy(client, {
    participantId: authority.participantId,
    envelopeId: authority.authorityEnvelopeId,
    trustKeyFile,
  });
  let request: FoundationPolicyRequest;
  if (current.policy.approvalActions.some((action) => action === input.actionIntentId)) {
    const candidate = await approvalCandidate(
      client,
      input,
      authority,
      current.activatedAt,
      trustKeyFile,
    );
    request = {
      kind: 'APPROVAL',
      actionIntentId: input.actionIntentId,
      candidateActionIntentId: candidate.action_intent_id,
      candidateOperationId: candidate.catalog_operation_id,
    };
  } else if (current.policy.readActions.some((action) => action === input.actionIntentId)) {
    request = { kind: 'READ_OR_SESSION', actionIntentId: input.actionIntentId };
  } else if (input.catalogOperationId) {
    request = {
      kind: 'MUTATION',
      actionIntentId: input.actionIntentId,
      catalogOperationId: input.catalogOperationId,
    };
  } else if (input.stepUpCandidateDigest) {
    const envelope = await participantEnvelopePolicySubject(
      client,
      authority.participantId,
      authority.principalId,
      input,
    );
    const candidate =
      envelope && envelope.createdAt >= current.activatedAt
        ? {
            action_intent_id: envelope.actionIntentId,
            catalog_operation_id: envelope.catalogOperationId,
            created_at: envelope.createdAt,
          }
        : await stepUpMutationCandidate(client, input, authority, current.activatedAt);
    request = {
      kind: 'MUTATION',
      actionIntentId: candidate.action_intent_id,
      catalogOperationId: candidate.catalog_operation_id,
    };
  } else throw denied();
  const decision = evaluateFoundationPolicy(current.policy, request, Date.now());
  if (decision.decision !== 'ALLOW') throw denied();
  if (input.stagedMutation) {
    const staged = await client.query(
      `select 1 from control.mutation_candidate candidate where candidate.participant_id=$1
        and candidate.privacy_domain_id=$2 and candidate.maker_principal_id=$3
        and candidate.action_intent_id=$4 and candidate.catalog_operation_id=$5
        and candidate.resource_id=$6 and candidate.candidate_digest=$7 and candidate.expected_revision=$8
        and candidate.created_at >= $9 and candidate.maker_assignment_id=$10
        and candidate.maker_assignment_row_version=$11 and candidate.maker_authority_envelope_id=$12
        and candidate.maker_authority_epoch=$13 and ${currentMutationCandidateSql('candidate')}`,
      [
        authority.participantId,
        input.privacyDomainId,
        authority.principalId,
        input.actionIntentId,
        input.catalogOperationId,
        input.resourceId,
        Buffer.from(input.stagedMutation.candidateDigest.slice(7), 'hex'),
        input.stagedMutation.expectedRevision,
        current.activatedAt,
        authority.assignmentId,
        authority.assignmentRowVersion,
        authority.authorityEnvelopeId,
        authority.authorityEpoch,
      ],
    );
    if (staged.rowCount !== 1) throw denied();
  }
  return { digest: `sha256:${current.digest.toString('hex')}`, facts: decision.facts, request };
}
