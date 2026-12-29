import type { PoolClient } from 'pg';
import {
  approvalReviewStates,
  foundationReviewRenewal,
  type ApprovalReviewStatus,
} from '@openpc/security-kernel';
import { onboardingOperations } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { readActiveFoundationPolicy } from '../../../identity-service/src/domain/foundation-policy-store.js';
import { readFoundationReviewRenewalPurpose } from '../../../identity-service/src/db/foundation-review-renewal.js';
import { IdentityKernelError } from '../../../identity-service/src/domain/identity-errors.js';
import { currentMutationCandidateSql } from '../../../identity-service/src/db/mutation-candidate-fence.js';
import type { PublicApprovalScope } from './public-approval-store.js';

/** Called before ranked actor fences: Foundation updates take the policy fence
 * first. Historical status and a preview purpose confer no execution authority. */
export async function readApprovalReviewStatus(
  client: PoolClient,
  scope: PublicApprovalScope,
  approvalId: string,
): Promise<ApprovalReviewStatus> {
  const unavailable: ApprovalReviewStatus = {
    state: approvalReviewStates.unavailable,
    foundation: null,
    renewalPurpose: null,
  };
  const selected = await client.query<{
    createdAt: Date;
    envelopeId: string;
    current: boolean;
    makerId: string;
    operation: string;
  }>(
    `
    select c.created_at as "createdAt",c.maker_authority_envelope_id::text as "envelopeId",
      ${currentMutationCandidateSql('c')} as current,c.maker_principal_id::text as "makerId",c.catalog_operation_id as operation
    from control.approval_request a join control.mutation_candidate c
      on c.participant_id=a.participant_id and c.privacy_domain_id=a.privacy_domain_id
      and a.subject_type='CONFIGURATION_CANDIDATE' and a.subject_id=c.mutation_candidate_id
      and a.subject_digest=c.candidate_digest and a.subject_version=c.expected_revision
      and a.action_intent_id=c.action_intent_id and a.maker_principal_id=c.maker_principal_id
    where a.participant_id=$1 and a.privacy_domain_id=$2 and a.approval_request_id=$3`,
    [scope.participantId, scope.privacyDomainId, approvalId],
  );
  const row = selected.rows[0],
    trustKeyFile = process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (selected.rowCount !== 1 || !row || !trustKeyFile) return unavailable;
  try {
    const current = await readActiveFoundationPolicy(client, {
      participantId: scope.participantId,
      envelopeId: row.envelopeId,
      trustKeyFile,
    });
    const state = !row.current
      ? approvalReviewStates.superseded
      : row.createdAt < current.activatedAt
        ? approvalReviewStates.required
        : approvalReviewStates.current;
    const renewal =
      state === approvalReviewStates.required &&
      row.makerId === scope.principalId &&
      row.operation === onboardingOperations.createAssignment
        ? await readFoundationReviewRenewalPurpose(
            client,
            {
              participantId: scope.participantId,
              privacyDomainId: scope.privacyDomainId,
              principalId: scope.principalId,
              authorityEnvelopeId: scope.authority.authorityEnvelopeId,
              trustKeyFile,
            },
            approvalId,
          )
        : undefined;
    return {
      state,
      foundation: {
        schemaVersion: foundationReviewRenewal.schemaVersion,
        cause: foundationReviewRenewal.cause,
        foundationPolicyId: current.policyId,
        foundationPolicyRevision: String(current.policy.revision),
        foundationPolicyDigest: 'sha256:' + current.digest.toString('hex'),
      },
      renewalPurpose: renewal?.request ?? null,
    };
  } catch (error) {
    if (error instanceof IdentityKernelError) return unavailable;
    throw error;
  }
}
