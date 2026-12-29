import type { PoolClient } from 'pg';
import {
  readPolicyVersionApprovalByDigest,
  policyVersionApprovalOperation,
} from '../../../identity-service/src/db/policy-version-approval-reads.js';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';

import { fenceFoundationApproval } from '../../../identity-service/src/domain/foundation-mutation-fence.js';
import { platformSuperAdminFenceEligible } from '../../../identity-service/src/db/platform-super-admin-fence.js';
import { readActiveFoundationPolicy } from '../../../identity-service/src/domain/foundation-policy-store.js';
import { foundationPolicySchema } from '../../../identity-service/src/domain/foundation-policy.js';
import { assertFoundationPolicySuccessor } from '../../../identity-service/src/domain/foundation-policy-successor.js';
import { ContractError } from '../domain/errors.js';
import type { PublicApprovalScope } from './public-approval-store.js';

/** Policy versions are immutable approval subjects, not configuration
 * candidates. Retain their actual owner, digest and creation boundary. */
export async function fenceLocalFoundationPolicyVersionApproval(
  client: PoolClient,
  scope: PublicApprovalScope,
  input: { readonly subjectId: string; readonly digest: Buffer; readonly makerPrincipalId: string },
): Promise<void> {
  if (process.env.OPENPC_LOCAL_RUNTIME !== '1') return;
  const trustKeyFile = process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (!trustKeyFile) throw new ContractError(onboardingErrors.approvalNotAuthorized);
  const version = await readPolicyVersionApprovalByDigest(
    client,
    scope,
    input.digest,
    input.makerPrincipalId,
  );
  if (!version || version.policyVersionId !== input.subjectId)
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  const operation = policyVersionApprovalOperation(version);
  await fenceFoundationApproval(client, {
    participantId: scope.participantId,
    envelopeId: scope.authority.authorityEnvelopeId,
    trustKeyFile,
    actionIntentId: scope.actionIntentId,
    candidateActionIntentId: operation.actionIntentId,
    candidateOperationId: operation.catalogOperationId,
    candidateCreatedAt: version.createdAt,
  });
}

/** Resolve the candidate from durable storage inside the approval transaction. */
export async function fenceLocalFoundationApproval(
  client: PoolClient,
  scope: PublicApprovalScope,
  candidateId: string,
  candidateDigest: Buffer,
): Promise<void> {
  if (process.env.OPENPC_LOCAL_RUNTIME !== '1') return;
  const trustKeyFile = process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (!trustKeyFile) {
    process.stderr.write('{"boundary":"foundation_approval","stage":"trust_configuration"}\n');
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  }
  const rows = await client.query<{
    action_intent_id: string;
    catalog_operation_id: string;
    created_at: Date;
    resource_id: string;
    candidate_document: unknown;
    expected_revision: string;
  }>(
    `select action_intent_id,catalog_operation_id,created_at,resource_id::text,candidate_document,expected_revision from control.mutation_candidate
     where participant_id=$1 and privacy_domain_id=$2 and mutation_candidate_id=$3 and candidate_digest=$4`,
    [scope.participantId, scope.privacyDomainId, candidateId, candidateDigest],
  );
  if (rows.rowCount !== 1 || !rows.rows[0]) {
    process.stderr.write('{"boundary":"foundation_approval","stage":"candidate_lookup"}\n');
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  }
  const candidate = rows.rows[0];
  try {
    if (
      candidate.catalog_operation_id === foundationPolicyAdministration.updateOperation &&
      candidate.action_intent_id === foundationPolicyAdministration.updateAction
    ) {
      const eligible = await platformSuperAdminFenceEligible(client, scope.participantId, {
        ...scope.authority,
        catalogOperationId: candidate.catalog_operation_id,
        actionIntentId: candidate.action_intent_id,
        resourceId: candidate.resource_id,
      });
      const current = await readActiveFoundationPolicy(client, {
        participantId: scope.participantId,
        envelopeId: scope.authority.authorityEnvelopeId,
        trustKeyFile,
      });
      const parsed = foundationPolicySchema.safeParse(candidate.candidate_document);
      if (
        !eligible ||
        !parsed.success ||
        current.policyId !== candidate.resource_id ||
        candidate.expected_revision !== String(current.policy.revision) ||
        candidate.created_at < current.activatedAt
      )
        throw new Error('Invalid policy candidate');
      await assertFoundationPolicySuccessor(client, current.policy, parsed.data, Date.now());
      return;
    }
    await fenceFoundationApproval(client, {
      participantId: scope.participantId,
      envelopeId: scope.authority.authorityEnvelopeId,
      trustKeyFile,
      actionIntentId: scope.actionIntentId,
      candidateActionIntentId: candidate.action_intent_id,
      candidateOperationId: candidate.catalog_operation_id,
      candidateCreatedAt: candidate.created_at,
    });
  } catch (error) {
    process.stderr.write(
      `${JSON.stringify({ boundary: 'foundation_approval', stage: 'policy_decision', classification: error instanceof Error ? error.name : 'unknown' })}\n`,
    );
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  }
}
