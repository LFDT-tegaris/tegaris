import type { PoolClient } from 'pg';
import { z } from 'zod';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { runtimeCeilingOperation } from '../../../../packages/security-kernel/src/runtime-ceiling-operation.js';
import { admitRuntimeCeilingSchema } from '../../../control-api/src/configuration/runtime-ceiling/contract.js';
import { readRuntimeCeilingGovernanceCandidate } from '../db/runtime-ceiling-governance-reads.js';
import { runtimeCeilingOperationReadTarget } from '../db/runtime-ceiling-reads.js';

/** Recognize one registered business family; this never supplies an actor grant.
 * Current signed Platform authority and foundation policy still decide access. */
export async function isRuntimeCeilingGovernanceScope(
  client: PoolClient,
  participantId: string,
  principalId: string,
  input: {
    privacyDomainId: string;
    actionIntentId: string;
    resourceId: string;
    catalogOperationId?: string;
    approvalCandidateDigest?: string;
    stepUpCandidateDigest?: string;
  },
): Promise<boolean> {
  if (input.catalogOperationId !== undefined) return false;
  if (input.actionIntentId === 'ACT-OPERATIONS_READ_OPERATION-V1')
    return z.uuidv7().safeParse(input.resourceId).success
      ? runtimeCeilingOperationReadTarget(client, { ...input, participantId })
      : false;
  const create = input.actionIntentId === onboardingActions.createApproval;
  const decide = input.actionIntentId === onboardingActions.approveRequest;
  const read = input.actionIntentId === onboardingActions.readApproval;
  const executionProof = input.actionIntentId === runtimeCeilingOperation.actionIntentId;
  if (!create && !decide && !read && !executionProof) return false;
  const digest = create ? input.approvalCandidateDigest : input.stepUpCandidateDigest;
  if (
    !z.uuidv7().safeParse(input.resourceId).success ||
    ((create || executionProof) && (!digest || !/^sha256:[0-9a-f]{64}$/u.test(digest))) ||
    (create && input.resourceId !== principalId)
  )
    return false;
  const candidate = await readRuntimeCeilingGovernanceCandidate(client, {
    participantId,
    privacyDomainId: input.privacyDomainId,
    ...(create || executionProof ? { digest: Buffer.from(digest!.slice(7), 'hex') } : {}),
    ...(decide || read ? { approvalId: input.resourceId } : {}),
    ...(executionProof ? { resourceId: input.resourceId } : {}),
  });
  const parsed = admitRuntimeCeilingSchema.safeParse(candidate?.document);
  if (!candidate || !parsed.success || parsed.data.resourceId !== candidate.resourceId)
    return false;
  // Retained approval reads do not renew authority or require an unconsumed candidate.
  if (read) return true;
  if (
    !candidate.candidateCurrent ||
    !candidate.candidateLive ||
    !['PROPOSED', 'APPROVAL_REQUESTED', 'APPROVED'].includes(candidate.candidateState)
  )
    return false;
  if (create || executionProof) return candidate.makerPrincipalId === principalId;
  return (
    candidate.approvalLive === true &&
    ['OPEN', 'APPROVED'].includes(candidate.approvalState ?? '') &&
    candidate.makerPrincipalId !== principalId &&
    (candidate.checkerPrincipalId === null || candidate.checkerPrincipalId === principalId)
  );
}
