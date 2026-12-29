import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { PoolClient } from 'pg';
import { type ApprovalResumePurpose } from '@openpc/security-kernel';
import type { IdentityRuntimeVerifier } from '../../../identity-service/src/domain/identity-runtime-crypto.js';
import { matchFoundationReviewRenewalPurpose } from '../../../identity-service/src/db/foundation-review-renewal.js';
import { lockLiveStepUpRecord } from '../../../identity-service/src/db/live-step-up.js';
import { verifyStoredStepUpEvidence } from '../../../identity-service/src/db/verified-step-up-evidence.js';
import type { PublicApprovalScope } from './public-approval-store.js';
import { ContractError } from '../domain/errors.js';

/** Take this fence before ranked actor/candidate locks, also on revalidation.
 * Renewal is permitted by current authority, never by the approval being renewed. */
export async function fenceFoundationApprovalRenewal(
  client: PoolClient,
  scope: PublicApprovalScope,
  approvalId: string,
  request: ApprovalResumePurpose,
) {
  const trustKeyFile = process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (!request.foundationReview || !trustKeyFile)
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  const selected = await matchFoundationReviewRenewalPurpose(
    client,
    {
      participantId: scope.participantId,
      privacyDomainId: scope.privacyDomainId,
      principalId: scope.principalId,
      authorityEnvelopeId: scope.authority.authorityEnvelopeId,
      trustKeyFile,
    },
    approvalId,
    request,
  );
  if (!selected) throw new ContractError(onboardingErrors.approvalNotAuthorized);
  return selected;
}

/** Authenticate the exact committed verification, then let the caller consume
 * this same one-use record atomically with the successor attempt and approval. */
export async function lockFoundationApprovalRenewalProof(
  client: PoolClient,
  scope: PublicApprovalScope,
  approvalId: string,
  requestDigest: Buffer,
  verifier: IdentityRuntimeVerifier | undefined,
) {
  const binding = {
    participantId: scope.participantId,
    privacyDomainId: scope.privacyDomainId,
    principalId: scope.principalId,
    sessionId: scope.authority.sessionId,
    participantEpoch: scope.authority.participantEpoch,
    principalEpoch: scope.authority.principalEpoch,
    actionIntentId: onboardingActions.updateApproval,
    resourceId: approvalId,
    resourceDigest: requestDigest,
    operationId: scope.operationId,
  };
  const record = await lockLiveStepUpRecord(client, binding);
  if (
    !(await verifyStoredStepUpEvidence(
      client,
      {
        participantId: scope.participantId,
        privacyDomainId: scope.privacyDomainId,
        principalId: scope.principalId,
        credentialId: record.signerCredentialId,
        credentialEpoch: record.signerCredentialEpoch,
        credentialPublicKey: record.credentialPublicKey,
        evidenceCbor: record.evidenceCbor,
        coseSign1: record.coseSign1,
        mfaChallengeId: record.mfaChallengeId,
        actionIntentId: binding.actionIntentId,
        candidateDigest: requestDigest,
        resourceId: approvalId,
      },
      verifier,
    ))
  )
    throw new ContractError(onboardingErrors.approvalNotAuthorized);
  return { binding, record };
}
