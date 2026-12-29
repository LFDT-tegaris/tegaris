import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { participantEnvelopePolicySubject } from '../../../identity-service/src/db/participant-envelope-policy-subject.js';
import { fenceFoundationApproval } from '../../../identity-service/src/domain/foundation-mutation-fence.js';
import { ContractError } from '../domain/errors.js';
import type { PublicApprovalScope } from './public-approval-store.js';

/** Envelopes have immutable proposal subjects, not configuration candidate
 * rows. Resolve the real local subject and recheck the same signed Foundation
 * policy at both effects. The submission/decision owners still fence actors,
 * current bounds and exact one-use proofs in this transaction. */
export async function fenceLocalFoundationEnvelopeApproval(
  client: PoolClient,
  scope: PublicApprovalScope,
  input: { envelopeId: string; digest: Buffer; approvalRequestId?: string },
) {
  if (process.env.OPENPC_LOCAL_RUNTIME !== '1') return;
  let stage = 'subject_resolution';
  try {
    const trustKeyFile = process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE;
    if (!trustKeyFile) throw new Error('Foundation trust is unavailable');
    const subject = await participantEnvelopePolicySubject(
      client,
      scope.participantId,
      scope.principalId,
      {
        privacyDomainId: scope.privacyDomainId,
        actionIntentId: scope.actionIntentId,
        resourceId: input.approvalRequestId ?? scope.principalId,
        ...(input.approvalRequestId
          ? {}
          : { approvalCandidateDigest: `sha256:${input.digest.toString('hex')}` }),
      },
    );
    if (!subject || subject.resourceId !== input.envelopeId)
      throw new Error('Envelope approval subject differs');
    stage = 'current_policy';
    await fenceFoundationApproval(client, {
      participantId: scope.participantId,
      envelopeId: scope.authority.authorityEnvelopeId,
      trustKeyFile,
      actionIntentId: scope.actionIntentId,
      candidateActionIntentId: subject.actionIntentId,
      candidateOperationId: subject.catalogOperationId,
      candidateCreatedAt: subject.createdAt,
    });
  } catch (error) {
    process.stderr.write(
      JSON.stringify({
        boundary: 'foundation_envelope_approval',
        stage,
        operationId: scope.operationId,
        actionIntentId: scope.actionIntentId,
        classification: error instanceof Error ? error.name : 'unknown',
      }) + '\n',
    );
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  }
}
