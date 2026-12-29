import type { z } from 'zod';
import type { ApprovalCandidateView } from '../../../../../../services/module-registry/src/approval-candidate-contract';
import {
  grantProposal,
  savedGrantReview,
} from '../../../../lib/workbench-shared/components/grant-workflow-contract';
import { candidate, responseReview, reviewSchema } from './grant-review';
import { digest } from './local-governance-api';
import type { IdentitySession, LocalConfig } from './local-runtime';
import { newReviewLifetime } from './review-lifetime';

/** Called only after exact original selector, maker, approval and owner reads
 * have been authorized. A fresh seal is not a new approval or execution grant. */
export function restoreCurrentGrantReview(
  runtime: LocalConfig,
  session: IdentitySession,
  proposal: z.infer<typeof grantProposal>,
  stored: ApprovalCandidateView,
  approvalId: string,
) {
  const until = Math.min(
    Date.parse(proposal.expiresAt),
    Date.parse(stored.expiresAt),
    proposal.mutation === 'CREATE' && proposal.proposedGrant.validUntil
      ? Date.parse(proposal.proposedGrant.validUntil)
      : Infinity,
  );
  if (
    proposal.kind !== 'assignment' ||
    proposal.state !== 'APPROVED' ||
    stored.state !== 'APPROVED' ||
    stored.reviewStatus?.state !== 'CURRENT' ||
    stored.successorApprovalRef !== null ||
    !stored.attemptId ||
    !stored.businessIdempotencyKey ||
    stored.attemptId !== proposal.attemptId ||
    stored.expectedRevision !== proposal.expectedRevision ||
    stored.candidateDigest !== proposal.candidateDigest ||
    digest(candidate(proposal)) !== proposal.candidateDigest ||
    proposal.proposedGrant.participantId !== session.participantId ||
    proposal.proposedGrant.privacyDomainIds.length !== 1 ||
    proposal.proposedGrant.privacyDomainIds[0] !== session.privacyDomainId ||
    !Number.isFinite(until) ||
    until <= Date.now()
  )
    return undefined;
  const lifetime = newReviewLifetime();
  const value = reviewSchema.parse({
    version: 1,
    ...lifetime,
    expiresAt: Math.min(lifetime.expiresAt, until),
    sessionId: session.sessionId,
    principalId: session.principalId,
    contextEpoch: session.contextEpoch,
    kind: proposal.kind,
    mutation: proposal.mutation,
    expectedRevision: proposal.expectedRevision,
    previousScopeDigest: proposal.previousScopeDigest,
    proposedGrant: proposal.proposedGrant,
    candidateDigest: proposal.candidateDigest,
    reason: 'Continue the original independently approved grant request.',
    idempotencyKey: stored.businessIdempotencyKey,
  });
  return savedGrantReview.parse({
    ...responseReview(value, runtime),
    approvalRequestId: approvalId,
  });
}
