import { uiProblemCodes } from '@openpc/ui-shell';
import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { approvalCheckerRoutingSchema } from '../../../../../../packages/security-kernel/src/approval-review';
import { onboardingErrors } from '../../../../../../packages/security-kernel/src/onboarding-identifiers';
import {
  grantRenewalSelector,
  grantRenewalIntent,
  grantRenewalPreview,
  grantRenewalRestored,
  type GrantRenewalIntent,
} from '../../../../lib/workbench-shared/components/grant-renewal-contract';
import {
  authenticated,
  localRuntimeConfig,
  sameOrigin,
  hasJsonContentType,
  readPublicCommand,
  safeProblem,
  sealBffPayload,
  openBffPayload,
  localOwnerFetch,
  type LocalConfig,
  type IdentitySession,
} from './local-runtime';
import {
  approval,
  approvalUpdateAction,
  contextAdmitted,
  csrf,
  digest,
  isResponse,
  ownerJson,
  publicHeaders,
  publicOperationSchema,
} from './local-governance-api';
import { readGrantApprovalCandidate, readExactGrantProposal } from './grant-renewal-owner';
import { newReviewLifetime, reviewLifetimeFields, reviewIsCurrent } from './review-lifetime';
import { candidate, responseReview, reviewSchema } from './grant-review';

const noStore = { 'Cache-Control': 'no-store' };
const renewalHandle = z.strictObject({
  ...reviewLifetimeFields,
  issuedAt: z.number().int().nonnegative(),
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid(),
  contextEpoch: z.string(),
  intent: grantRenewalIntent,
});
const command = z.discriminatedUnion('command', [
  grantRenewalSelector.extend({
    command: z.literal('PREVIEW_RENEWAL'),
    renewalKey: grantRenewalIntent.shape.renewalKey,
  }),
  z.strictObject({
    command: z.literal('REQUEST_REVIEW'),
    reviewToken: z.string().min(80).max(65536),
  }),
  z.strictObject({ command: z.literal('RESTORE_REVIEW'), intent: grantRenewalIntent }),
]);

async function original(
  runtime: LocalConfig,
  session: IdentitySession,
  selector: z.infer<typeof grantRenewalSelector>,
  request: NextRequest,
) {
  const [current, stored, proposal] = await Promise.all([
    approval(runtime, session, selector.originalApprovalId, request),
    readGrantApprovalCandidate(runtime, session, selector.originalApprovalId, request),
    readExactGrantProposal(
      runtime,
      session,
      selector.originalApprovalId,
      selector.candidateDigest,
      request,
    ),
  ]);
  if (isResponse(current)) return current;
  if (isResponse(stored)) return stored;
  if (isResponse(proposal)) return proposal;
  if (
    current.makerSubjectRef !== `urn:openpc:resource:${session.principalId}` ||
    current.candidateDigest !== selector.candidateDigest ||
    stored.candidateDigest !== selector.candidateDigest ||
    stored.resourceRef !== `urn:openpc:resource:${selector.grantId}` ||
    proposal.resourceId !== selector.grantId ||
    proposal.kind !== 'assignment' ||
    proposal.mutation !== 'CREATE' ||
    stored.attemptId !== proposal.attemptId ||
    stored.expectedRevision !== proposal.expectedRevision ||
    proposal.proposedGrant.participantId !== session.participantId ||
    proposal.proposedGrant.privacyDomainIds.length !== 1 ||
    proposal.proposedGrant.privacyDomainIds[0] !== session.privacyDomainId ||
    !stored.checkerRouting ||
    !stored.reviewStatus ||
    digest(candidate(proposal)) !== selector.candidateDigest
  )
    return safeProblem(onboardingErrors.invalidMutationAuthority, request);
  return { current, stored, proposal };
}

async function restore(
  runtime: LocalConfig,
  session: IdentitySession,
  intent: GrantRenewalIntent,
  request: NextRequest,
) {
  const parent = await original(runtime, session, intent, request);
  if (isResponse(parent)) return parent;
  if (!parent.stored.successorApprovalRef) return safeProblem(uiProblemCodes.staleContext, request);
  const nextId = parent.stored.successorApprovalRef.slice(-36);
  const next = await original(runtime, session, { ...intent, originalApprovalId: nextId }, request);
  if (isResponse(next)) return next;
  const operation = next.stored.renewalOperation;
  if (
    next.stored.predecessorApprovalRef !== parent.stored.approvalRequestId ||
    next.stored.successorApprovalRef !== null ||
    next.stored.reviewStatus?.state !== 'CURRENT' ||
    !operation ||
    operation.idempotencyKey !== intent.renewalKey ||
    operation.inputDigest !== digest(intent.purpose) ||
    (intent.operationRef !== undefined && intent.operationRef !== operation.operationRef) ||
    next.stored.businessIdempotencyKey !== parent.stored.businessIdempotencyKey ||
    !next.stored.businessIdempotencyKey ||
    next.stored.state === 'CONSUMED' ||
    Date.parse(next.stored.expiresAt) <= Date.now() ||
    !['REQUESTED', 'APPROVED'].includes(next.current.state) ||
    digest(next.proposal.proposedGrant) !== digest(parent.proposal.proposedGrant) ||
    digest(next.stored.checkerRouting) !== digest(parent.stored.checkerRouting)
  )
    return safeProblem(uiProblemCodes.staleContext, request);
  const lifetime = newReviewLifetime();
  const value = reviewSchema.parse({
    version: 1,
    ...lifetime,
    expiresAt: Math.min(lifetime.expiresAt, Date.parse(next.stored.expiresAt)),
    sessionId: session.sessionId,
    principalId: session.principalId,
    contextEpoch: session.contextEpoch,
    kind: next.proposal.kind,
    mutation: next.proposal.mutation,
    expectedRevision: next.proposal.expectedRevision,
    proposedGrant: next.proposal.proposedGrant,
    candidateDigest: next.proposal.candidateDigest,
    reason: intent.purpose.reason,
    idempotencyKey: next.stored.businessIdempotencyKey,
  });
  const result = grantRenewalRestored.parse({
    intent: { ...intent, operationRef: operation.operationRef },
    restored: { ...responseReview(value, runtime), approvalRequestId: nextId },
    proposal: next.proposal,
  });
  return NextResponse.json(result, { status: 200, headers: noStore });
}

export async function mutateGrantRenewal(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime || !sameOrigin(request) || !hasJsonContentType(request.headers.get('content-type')))
    return safeProblem(onboardingErrors.invalidAuthentication, request);
  const session = await authenticated(request, runtime);
  if (!session || !contextAdmitted(session))
    return safeProblem(onboardingErrors.invalidMutationAuthority, request);
  const parsed = command.safeParse(await readPublicCommand(request, 73728));
  if (!parsed.success) return safeProblem(uiProblemCodes.invalidRequest, request);
  const input = parsed.data;
  if (input.command === 'RESTORE_REVIEW') return restore(runtime, session, input.intent, request);
  if (input.command === 'PREVIEW_RENEWAL') {
    const selected = await original(runtime, session, input, request);
    if (isResponse(selected)) return selected;
    const purpose = selected.stored.reviewStatus?.renewalPurpose;
    if (
      selected.stored.reviewStatus?.state !== 'REVIEW_REQUIRED' ||
      !purpose ||
      !selected.stored.canRequestResume ||
      selected.stored.successorApprovalRef !== null ||
      selected.stored.state === 'CONSUMED' ||
      purpose.approvalRequestId !== selected.stored.approvalRequestId ||
      purpose.candidateDigest !== input.candidateDigest ||
      purpose.predecessorCandidateId !== selected.stored.attemptId
    )
      return safeProblem(uiProblemCodes.staleContext, request);
    const intent = grantRenewalIntent.parse({
      originalApprovalId: input.originalApprovalId,
      grantId: input.grantId,
      candidateDigest: input.candidateDigest,
      renewalKey: input.renewalKey,
      purpose,
    });
    const lifetime = newReviewLifetime();
    const handle = renewalHandle.parse({
      ...lifetime,
      expiresAt: Math.min(
        lifetime.expiresAt,
        Date.parse(selected.proposal.proposedGrant.validUntil ?? selected.stored.expiresAt),
      ),
      sessionId: session.sessionId,
      principalId: session.principalId,
      participantId: session.participantId,
      privacyDomainId: session.privacyDomainId,
      contextEpoch: session.contextEpoch,
      intent,
    });
    const result = grantRenewalPreview.parse({
      intent,
      reviewToken: sealBffPayload(handle, runtime.cookieKey, 'grant-renewal'),
      proposal: selected.proposal,
      checkerRouting: approvalCheckerRoutingSchema.parse(selected.stored.checkerRouting),
      stepUp: {
        actionIntentId: approvalUpdateAction.id,
        actionIntentDigest: approvalUpdateAction.digest,
        resourceId: input.originalApprovalId,
        resourceDigest: digest(purpose),
      },
    });
    return NextResponse.json(result, { status: 200, headers: noStore });
  }
  const opened = renewalHandle.safeParse(
    openBffPayload(input.reviewToken, runtime.cookieKey, 'grant-renewal'),
  );
  if (
    !opened.success ||
    !reviewIsCurrent(opened.data) ||
    opened.data.sessionId !== session.sessionId ||
    opened.data.principalId !== session.principalId ||
    opened.data.contextEpoch !== session.contextEpoch ||
    opened.data.participantId !== session.participantId ||
    opened.data.privacyDomainId !== session.privacyDomainId
  )
    return safeProblem(onboardingErrors.invalidMutationAuthority, request);
  const intent = opened.data.intent;
  const selected = await original(runtime, session, intent, request);
  if (isResponse(selected)) return selected;
  // Observe any committed successor before considering another network dispatch.
  if (selected.stored.successorApprovalRef) return restore(runtime, session, intent, request);
  if (
    selected.stored.reviewStatus?.state !== 'REVIEW_REQUIRED' ||
    digest(selected.stored.reviewStatus.renewalPurpose) !== digest(intent.purpose)
  )
    return safeProblem(uiProblemCodes.staleContext, request);
  const csrfToken = await csrf(runtime, session, approvalUpdateAction.id);
  if (!csrfToken) return safeProblem(onboardingErrors.invalidMutationAuthority, request);
  const { approvalRequestId, ...body } = intent.purpose;
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/approval-requests/${encodeURIComponent(approvalRequestId)}`,
    {
      method: 'PATCH',
      cache: 'no-store',
      signal: request.signal,
      headers: {
        ...publicHeaders(runtime, session),
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
        'Idempotency-Key': intent.renewalKey,
        'X-OpenPC-Action-Intent-Digest': approvalUpdateAction.digest,
        'If-Match': `"${digest({ resourceId: intent.originalApprovalId, revision: intent.purpose.expectedRevision })}"`,
      },
      body: JSON.stringify(body),
    },
  ).catch(() => undefined);
  const operation = await ownerJson(response, publicOperationSchema, request);
  if (isResponse(operation)) return operation;
  if (
    operation.idempotencyKey !== intent.renewalKey ||
    operation.actionIntentId !== approvalUpdateAction.id
  )
    return safeProblem(uiProblemCodes.unavailable, request);
  return restore(
    runtime,
    session,
    { ...intent, operationRef: 'urn:openpc:operation:' + operation.operationId },
    request,
  );
}
