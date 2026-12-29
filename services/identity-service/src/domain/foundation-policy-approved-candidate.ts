import type { PoolClient } from 'pg';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import { foundationPolicySchema, type FoundationPolicy } from './foundation-policy.js';
import { IdentityKernelError } from './identity-errors.js';

/** Select the exact unexpired, independently approved candidate for its maker. */
export async function lockApprovedFoundationPolicyCandidate(
  client: PoolClient,
  input: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly makerPrincipalId: string;
    readonly policyId: string;
    readonly candidateDigest: string;
    readonly approvalRequestId: string;
  },
): Promise<{
  readonly candidate: FoundationPolicy;
  readonly expectedRevision: string;
  readonly idempotencyKey: string;
}> {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  if (!/^sha256:[0-9a-f]{64}$/u.test(input.candidateDigest)) throw denied();
  const result = await client.query<{
    document: unknown;
    expected_revision: string;
    idempotency_key: string;
  }>(
    `select candidate.candidate_document as document,
       candidate.expected_revision::text, candidate.idempotency_key
     from control.mutation_candidate candidate
     join control.approval_request approval on approval.participant_id=candidate.participant_id
       and approval.privacy_domain_id=candidate.privacy_domain_id
       and approval.subject_type='CONFIGURATION_CANDIDATE'
       and approval.subject_id=candidate.mutation_candidate_id
       and approval.subject_digest=candidate.candidate_digest
       and approval.subject_version=candidate.expected_revision
       and approval.action_intent_id=candidate.action_intent_id
       and approval.maker_principal_id=candidate.maker_principal_id
       and approval.state='APPROVED' and approval.expires_at>clock_timestamp()
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
       and candidate.maker_principal_id=$3 and candidate.resource_id=$4
       and candidate.candidate_digest=$5 and approval.approval_request_id=$6
       and candidate.action_intent_id=$7 and candidate.catalog_operation_id=$8
       and candidate.resource_type=$9 and candidate.operation_class='UPDATE'
       and candidate.state='APPROVED' and candidate.expires_at>clock_timestamp()
       and ${currentMutationCandidateSql('candidate')}
     for update of candidate, approval`,
    [
      input.participantId,
      input.privacyDomainId,
      input.makerPrincipalId,
      input.policyId,
      Buffer.from(input.candidateDigest.slice(7), 'hex'),
      input.approvalRequestId,
      foundationPolicyAdministration.updateAction,
      foundationPolicyAdministration.updateOperation,
      foundationPolicyAdministration.resourceType,
    ],
  );
  const row = result.rows[0];
  if (result.rowCount !== 1 || !row) throw denied();
  const candidate = foundationPolicySchema.safeParse(row.document);
  if (!candidate.success || canonicalAuthorizationDigest(candidate.data) !== input.candidateDigest)
    throw denied();
  return {
    candidate: candidate.data,
    expectedRevision: row.expected_revision,
    idempotencyKey: row.idempotency_key,
  };
}
