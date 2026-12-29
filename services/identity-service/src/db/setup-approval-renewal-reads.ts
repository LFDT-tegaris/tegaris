import type { PoolClient } from 'pg';
import type { DiscoveryApprovalResumePurpose } from '../contracts/discovery-certificate-recovery.js';
import type { PolicyAuthorizationContext } from '../domain/policy-authorization.js';
import { setupSessionChangeSql } from '../../../module-registry/src/db/setup-approval-renewal.js';

/** Renewal selects a retained purpose; it never authorizes execution of an expired candidate. */
export async function readSetupSessionRenewalCandidate(
  client: PoolClient,
  authority: PolicyAuthorizationContext,
  privacyDomainId: string,
  approvalId: string,
  purpose: DiscoveryApprovalResumePurpose,
  activatedAt: Date,
) {
  if (purpose.approvalRequestId !== `urn:openpc:resource:${approvalId}`) return undefined;
  const result = await client.query<{
    action_intent_id: string;
    catalog_operation_id: string;
    created_at: Date;
  }>(
    `select c.action_intent_id,c.catalog_operation_id,c.created_at
       from control.mutation_candidate c
       join control.approval_request approval on approval.participant_id=c.participant_id
         and approval.privacy_domain_id=c.privacy_domain_id and approval.subject_id=c.mutation_candidate_id
       join control.action_intent intent on intent.action_intent_id=$4
       where c.participant_id=$1 and c.privacy_domain_id=$2 and approval.approval_request_id=$3
         and ${setupSessionChangeSql('AUTHORIZE')}
         and c.created_at >= $8 and approval.created_at >= $8
         and c.mutation_candidate_id=$9 and c.candidate_digest=$10
         and approval.row_version=$11 and c.attempt=$12
         and intent.semantic_digest=$13
         and approval.action_intent_id=c.action_intent_id
         and approval.checker_principal_id is not null
         and approval.checker_principal_id<>c.maker_principal_id`,
    [
      authority.participantId,
      privacyDomainId,
      approvalId,
      purpose.actionIntentId,
      authority.principalId,
      authority.sessionId,
      authority.sessionEpoch,
      activatedAt,
      purpose.predecessorCandidateId,
      Buffer.from(purpose.candidateDigest.slice(7), 'hex'),
      purpose.expectedRevision,
      purpose.expectedAttempt,
      Buffer.from(purpose.actionIntentDigest.slice(7), 'hex'),
    ],
  );
  return result.rowCount === 1 ? result.rows[0] : undefined;
}
