import { readGrantApprovalList } from './grant-approval-list';
import { workbenchRead } from './workbench-read';
import { readGrantApprovalCandidate } from './grant-renewal-owner';
import { restoreCurrentGrantReview } from './current-grant-review';
import type { ApprovalReviewStatus } from '../../../../../../packages/security-kernel/src/approval-review';
import {
  responseReview,
  openReview,
  grantAction,
  grantBody,
  candidate,
  reviewSchema,
  type Review,
} from './grant-review';
import { newReviewLifetime } from './review-lifetime';
import { runtimeRoleProjectionFields } from '../../../../lib/workbench-shared/lib/runtime-role';
import { authorityRoleClasses } from '../../../../../../packages/security-kernel/src/authority-role-classes';
import { NextResponse, type NextRequest } from 'next/server';
import { readPendingAdministrator } from './platform-administrator-selection';
import { platformSession } from './local-rpc-access-workbench';
import {
  grantKinds,
  grantRevision,
  grantPermission,
  grantRecord,
  grantReadback,
  grantProposal,
} from '../../../../lib/workbench-shared/components/grant-workflow-contract';
import { z } from 'zod';
import { readApprovalSummaries } from './local-approval-summaries';
import {
  approval,
  approvalCreateAction,
  approvalDecisionAction,
  approveGovernanceRequest,
  checkerPrincipalId,
  contextAdmitted,
  csrf,
  digest,
  digestSchema,
  isResponse,
  ownerFailure,
  ownerJson,
  logOwnerFailure,
  participantId as legacyPlatformParticipantId,
  privacyDomainId as legacyPlatformPrivacyDomainId,
  publicHeaders,
  publicOperationSchema,
  timestampSchema,
  uuidSchema,
  participantReadVerification,
} from './local-governance-api';
import {
  authenticated,
  hasJsonContentType,
  localRuntimeConfig,
  localOwnerFetch,
  readPublicCommand,
  responseIds,
  safeProblem,
  sameOrigin,
  type IdentitySession,
  type LocalConfig,
} from './local-runtime';

const noStore = { 'Cache-Control': 'no-store' };
const revision = grantRevision;
const proposal = grantProposal;
const readback = grantReadback;
const reason = z.string().trim().min(10).max(1024);
const memberRolePreview = z.strictObject({
  command: z.literal('PREVIEW_MEMBER_ROLE'),
  principalId: z.uuidv7(),
  roleId: z.uuidv7(),
  reason,
});
const requestedScope = grantPermission
  .omit({ privacyDomainIds: true })
  .extend({ validUntil: timestampSchema });
const preview = z.discriminatedUnion('command', [
  z.strictObject({
    command: z.literal('PREVIEW_NARROW_SCOPE'),
    grantId: uuidSchema,
    resourceIds: z.array(z.string()).min(1).max(256),
    reason,
  }),
  requestedScope
    .extend({
      command: z.literal('PREVIEW_ASSIGN'),
      assignmentId: uuidSchema.optional(),
      principalId: uuidSchema,
      groupId: uuidSchema.optional(),
      authorityEnvelopeId: uuidSchema,
      roleId: z
        .string()
        .regex(/^urn:openpc:role:[0-9a-f-]{36}$/u)
        .optional(),
      reason,
      resourceReservationId: z.uuidv7().optional(),
    })
    .strict(),
  requestedScope
    .extend({
      command: z.literal('PREVIEW_DELEGATE'),
      granteeId: uuidSchema,
      parentId: uuidSchema,
      parentKind: grantKinds,
      reason,
      resourceReservationId: z.uuidv7().optional(),
    })
    .strict(),
  z
    .object({
      command: z.literal('PREVIEW_REVOKE'),
      kind: grantKinds,
      grantId: uuidSchema,
      reason,
      resourceReservationId: z.uuidv7().optional(),
    })
    .strict(),
]);
const tokenInput = z.discriminatedUnion('command', [
  z
    .object({
      command: z.literal('SUBMIT'),
      reviewToken: z.string().min(80).max(65536),
    })
    .strict(),
  z
    .object({
      command: z.literal('COMMIT'),
      reviewToken: z.string().min(80).max(65536),
      approvalRequestId: uuidSchema,
      simulateResponseLoss: z.boolean().optional(),
    })
    .strict(),
]);
const approveInput = z
  .object({
    command: z.literal('APPROVE'),
    approvalRequestId: uuidSchema,
    candidateDigest: digestSchema,
  })
  .strict();

async function ownerRead<T>(
  runtime: LocalConfig,
  session: IdentitySession,
  path: string,
  schema: z.ZodType<T>,
  request: NextRequest,
  verificationTarget?: string,
) {
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}${path.startsWith('/v1/') ? path : `/v1/participants/${session.participantId}/${path}`}`,
    {
      cache: 'no-store',
      signal: request.signal,
      headers: {
        ...(verificationTarget ? { 'OpenPC-Read-Verification': '1' } : {}),
        'Authorization': `Bearer ${session.sessionToken}`,
        'Cookie': `__Host-openpc_session=${session.sessionToken}`,
        'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${session.privacyDomainId}`,
      },
    },
  ).catch(() => undefined);
  if (verificationTarget) {
    const verification = await participantReadVerification(response, session, verificationTarget);
    if (verification) return verification;
  }
  return ownerJson(response, schema, request);
}
async function writeGrant(
  runtime: LocalConfig,
  session: IdentitySession,
  value: Review,
  approvalId: string,
) {
  const action = grantAction(value);
  const csrfToken = await csrf(runtime, session, action.id);
  if (!csrfToken) return undefined;
  const target =
    value.mutation === 'NARROW_SCOPE'
      ? `assignments/${value.proposedGrant.id}/scope`
      : `${value.kind}s${value.mutation === 'REVOKE' ? `/${value.proposedGrant.id}` : ''}`;
  return fetch(`${runtime.publicApiUrl}/v1/participants/${session.participantId}/${target}`, {
    method:
      value.mutation === 'NARROW_SCOPE' ? 'PATCH' : value.mutation === 'REVOKE' ? 'DELETE' : 'POST',
    cache: 'no-store',
    headers: {
      'Authorization': `Bearer ${session.sessionToken}`,
      'Content-Type': 'application/json',
      'Origin': new URL(runtime.publicApiUrl).origin,
      'X-CSRF-Token': csrfToken,
      'Idempotency-Key': value.idempotencyKey,
      'X-OpenPC-Aggregate-Version': value.expectedRevision,
      'X-OpenPC-Approval-Request-ID': approvalId,
      'OpenPC-Action-Intent-Digest': action.digest,
    },
    body: JSON.stringify(grantBody(value)),
  }).catch(() => undefined);
}
function withinSource(
  child: z.infer<typeof grantPermission>,
  source: z.infer<typeof grantPermission>,
  delegation: boolean,
) {
  const subset = (values: string[], allowed: string[]) =>
    values.every((value) => allowed.includes(value));
  return (
    subset(child.privacyDomainIds, source.privacyDomainIds) &&
    subset(child.actionIntentIds, source.actionIntentIds) &&
    subset(child.capabilityIds, source.capabilityIds) &&
    (source.resourceIds.includes('*') || subset(child.resourceIds, source.resourceIds)) &&
    subset(child.riskClasses, source.riskClasses) &&
    Date.parse(child.validFrom) >= Date.parse(source.validFrom) &&
    (source.validUntil === null ||
      (child.validUntil !== null &&
        Date.parse(child.validUntil) <= Date.parse(source.validUntil))) &&
    (!source.makerCheckerRequired || child.makerCheckerRequired) &&
    (!source.stepUpRequired || child.stepUpRequired) &&
    (delegation
      ? child.onwardDelegationDepth < source.onwardDelegationDepth
      : child.onwardDelegationDepth <= source.onwardDelegationDepth)
  );
}
async function previewReview(
  input: z.infer<typeof preview>,
  runtime: LocalConfig,
  session: IdentitySession,
  request: NextRequest,
) {
  const participantId = session.participantId;
  const privacyDomainId = session.privacyDomainId;
  if (!privacyDomainId) return safeProblem('PC-AUTH-0005', request);
  let kind: Review['kind'];
  let proposedGrant: Review['proposedGrant'];
  let expectedRevision = '0';
  let previousScopeDigest: string | undefined;
  if (input.command === 'PREVIEW_NARROW_SCOPE') {
    if (session.contextMode !== 'PARTICIPANT') return safeProblem('PC-AUTH-0005', request);
    const current = await ownerRead(
      runtime,
      session,
      `assignments/${input.grantId}`,
      readback,
      request,
    );
    if (isResponse(current)) return current;
    const assignment = current.effect;
    if (
      !('principalId' in assignment) ||
      assignment.state !== 'ACTIVE' ||
      !assignment.capabilityIds.length ||
      assignment.actionIntentIds.length ||
      assignment.onwardDelegationDepth !== 0 ||
      assignment.groupId ||
      new Set(input.resourceIds).size !== input.resourceIds.length ||
      input.resourceIds.length >= assignment.resourceIds.length ||
      !input.resourceIds.every(
        (id) => assignment.resourceIds.includes(id) && id.startsWith('urn:openpc:resource:'),
      )
    )
      return safeProblem('PC-DATA-6004', request);
    kind = 'assignment';
    expectedRevision = current.revision;
    previousScopeDigest = assignment.scopeDigest;
    const permission = {
      ...grantPermission.strip().parse(assignment),
      resourceIds: input.resourceIds,
    };
    proposedGrant = {
      ...assignment,
      ...permission,
      scopeDigest: digest({ participantId, ...permission }),
    };
  } else if (input.command === 'PREVIEW_REVOKE') {
    const current = await ownerRead(
      runtime,
      session,
      `${input.kind}s/${input.grantId}`,
      readback,
      request,
    );
    if (isResponse(current)) return current;
    if (!['ACTIVE', 'SUSPENDED'].includes(current.effect.state))
      return safeProblem('PC-DATA-6007', request);
    kind = input.kind;
    expectedRevision = current.revision;
    proposedGrant = { ...current.effect, state: 'REVOKED' };
  } else {
    const subjectId = input.command === 'PREVIEW_ASSIGN' ? input.principalId : input.granteeId;
    const subject = await ownerRead(
      runtime,
      session,
      `/v1/identity/principals/${subjectId}`,
      z.object({
        effect: z.object({
          principalId: uuidSchema,
          participantId: z.literal(participantId),
          state: z.string(),
        }),
        operationId: uuidSchema.nullable(),
      }),
      request,
    );
    if (isResponse(subject)) return subject;
    if (subject.effect.state !== 'ACTIVE') return safeProblem('PC-DATA-6007', request);
    const permission = grantPermission.parse({
      privacyDomainIds: [privacyDomainId],
      actionIntentIds: [...input.actionIntentIds].sort(),
      capabilityIds: [...input.capabilityIds].sort(),
      resourceIds: [...input.resourceIds].sort(),
      riskClasses: [...input.riskClasses].sort(),
      validFrom: new Date(input.validFrom).toISOString(),
      validUntil: new Date(input.validUntil).toISOString(),
      makerCheckerRequired: input.makerCheckerRequired,
      stepUpRequired: input.stepUpRequired,
      onwardDelegationDepth: input.onwardDelegationDepth,
    });
    if (
      Date.parse(permission.validUntil!) <= Date.now() ||
      Date.parse(permission.validUntil!) <= Date.parse(permission.validFrom)
    )
      return safeProblem('PC-DATA-6004', request);
    const common = {
      ...permission,
      id:
        input.command === 'PREVIEW_ASSIGN'
          ? (input.assignmentId ?? responseIds().requestId)
          : responseIds().requestId,
      participantId,
      state: 'ACTIVE' as const,
      delegationEpoch: '0',
      scopeDigest: digest({ participantId, ...permission }),
    };
    if (input.command === 'PREVIEW_ASSIGN') {
      const envelope = await ownerRead(
        runtime,
        session,
        `envelopes/${input.authorityEnvelopeId}`,
        z.object({
          effect: grantPermission.extend({
            id: uuidSchema,
            participantId: z.literal(participantId),
            state: z.string(),
            authorityEpoch: revision,
            revision,
            semanticDigest: digestSchema,
          }),
          operationId: uuidSchema.nullable(),
        }),
        request,
      );
      if (isResponse(envelope)) return envelope;
      if (envelope.effect.state !== 'ACTIVE') return safeProblem('PC-DATA-6007', request);
      if (!withinSource(permission, envelope.effect, false))
        return safeProblem('PC-DATA-6004', request);
      if (input.roleId) {
        const role = await ownerRead(
          runtime,
          session,
          `roles/${input.roleId.slice(-36)}`,
          z.object({
            effect: z.object({
              roleId: z.literal(input.roleId),
              state: z.string(),
              actionIntentIds: z.array(z.string()),
              ...runtimeRoleProjectionFields,
            }),
          }),
          request,
        );
        if (isResponse(role)) return role;
        if (role.effect.state !== 'ACTIVE') return safeProblem('PC-DATA-6007', request);
        if (
          permission.actionIntentIds.length === 0 &&
          (role.effect.roleClass !== authorityRoleClasses.runtime ||
            !permission.capabilityIds.every((capability) =>
              (role.effect.runtimeCapabilityIds ?? []).includes(capability),
            ))
        )
          return safeProblem('PC-DATA-6004', request);
        if (
          !permission.actionIntentIds.every((action) =>
            role.effect.actionIntentIds.includes(action),
          )
        )
          return safeProblem('PC-DATA-6004', request);
      }
      kind = 'assignment';
      proposedGrant = {
        ...common,
        principalId: subjectId,
        authorityEnvelopeId: input.authorityEnvelopeId,
        ...(input.roleId ? { roleId: input.roleId } : {}),
        ...(input.groupId ? { groupId: input.groupId } : {}),
      };
    } else {
      if (subjectId === session.principalId) return safeProblem('PC-DATA-6004', request);
      const parent = await ownerRead(
        runtime,
        session,
        `${input.parentKind}s/${input.parentId}`,
        readback,
        request,
      );
      if (isResponse(parent)) return parent;
      const grantor =
        'principalId' in parent.effect ? parent.effect.principalId : parent.effect.granteeId;
      if (
        parent.effect.state !== 'ACTIVE' ||
        grantor !== session.principalId ||
        !withinSource(permission, parent.effect, true)
      )
        return safeProblem('PC-DATA-6004', request);
      kind = 'delegation';
      proposedGrant = {
        ...common,
        parentId: input.parentId,
        granteeId: subjectId,
        grantorId: session.principalId,
      };
    }
  }
  const mutation =
    input.command === 'PREVIEW_NARROW_SCOPE'
      ? 'NARROW_SCOPE'
      : input.command === 'PREVIEW_REVOKE'
        ? ('REVOKE' as const)
        : ('CREATE' as const);
  return reviewSchema.parse({
    version: 1,
    ...newReviewLifetime(),
    sessionId: session.sessionId,
    principalId: session.principalId,
    contextEpoch: session.contextEpoch,
    kind,
    mutation,
    expectedRevision,
    reason: input.reason,
    resourceReservationId:
      'resourceReservationId' in input ? input.resourceReservationId : undefined,
    previousScopeDigest,
    proposedGrant,
    candidateDigest: digest(
      candidate({ kind, mutation, proposedGrant, previousScopeDigest, expectedRevision }),
    ),
    idempotencyKey: `grant-workbench-${responseIds().requestId}`,
  });
}

async function admittedGrantSession(
  runtime: LocalConfig,
  request: NextRequest,
  raw?: IdentitySession,
) {
  const current = raw ?? (await authenticated(request, runtime));
  if (!current) return undefined;
  if (contextAdmitted(current)) return current;
  if (request.nextUrl.searchParams.get('mode') !== 'platform-handoff') return undefined;
  const selected = await platformSession(runtime, current, request);
  if (!selected || isResponse(selected)) return selected;
  // This existing local workbench owns one Participant/privacy pair. Metadata,
  // never caller input, must bind a Platform handoff to that same owner.
  return selected.participantId === legacyPlatformParticipantId &&
    selected.privacyDomainId === legacyPlatformPrivacyDomainId
    ? selected
    : undefined;
}

export async function readGrantWorkbench(request: NextRequest) {
  const readStartedAt = performance.now();
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return undefined;
  const rawSession = await authenticated(request, runtime);
  if (!rawSession) return safeProblem('PC-AUTH-0005', request);
  const session = await admittedGrantSession(runtime, request, rawSession);
  if (!session || isResponse(session)) return session ?? safeProblem('PC-AUTH-0005', request);
  if ([...request.nextUrl.searchParams.keys()].some((key) => key.startsWith('original')))
    return readOriginalGrant(runtime, session, rawSession, request);
  const requestedRead = request.nextUrl.searchParams.get('read');
  const projection = requestedRead === null ? undefined : workbenchRead.safeParse(requestedRead);
  if (projection && !projection.success) return safeProblem('PC-DATA-6004', request);
  const read = projection?.success ? projection.data : undefined;
  const sessionContextMs = Math.round(performance.now() - readStartedAt);
  const cursor = request.nextUrl.searchParams.get('cursor');
  if (cursor && !z.string().min(1).max(8192).safeParse(cursor).success)
    return safeProblem('PC-DATA-6004', request);
  const grantId = request.nextUrl.searchParams.get('grantId');
  const kind = grantKinds.safeParse(request.nextUrl.searchParams.get('kind') ?? 'assignment');
  if (!kind.success || (grantId && !uuidSchema.safeParse(grantId).success))
    return safeProblem('PC-DATA-6004', request);
  if (session.contextMode === 'PLATFORM' && kind.data !== 'assignment')
    return safeProblem('PC-AUTH-0005', request);
  const approvalSelector = request.nextUrl.searchParams.get('approvalRequestId');
  if (approvalSelector && !uuidSchema.safeParse(approvalSelector).success)
    return safeProblem('PC-DATA-6004', request);
  const selectedApproval =
    session.contextMode === 'PLATFORM' && approvalSelector
      ? await approval(runtime, session, approvalSelector, request)
      : undefined;
  if (isResponse(selectedApproval)) return selectedApproval;
  if (
    (read === 'resource' && !grantId) ||
    (read && read !== 'resource' && grantId) ||
    (read && cursor && read !== 'approvals')
  )
    return safeProblem('PC-DATA-6004', request);
  const detailId = request.nextUrl.searchParams.get('detailApprovalId');
  if (detailId && !uuidSchema.safeParse(detailId).success)
    return safeProblem('PC-DATA-6004', request);
  const detailItem = detailId
    ? await approval(runtime, session, detailId, request)
    : selectedApproval;
  if (isResponse(detailItem)) return detailItem;
  let fullApproval: undefined | Record<string, unknown>;
  if (detailItem) {
    const item = detailItem;
    const detail = await ownerRead(
      runtime,
      session,
      `grant-proposals/${encodeURIComponent(item.candidateDigest)}?approvalRequestId=${item.approvalRequestId.slice('urn:openpc:resource:'.length)}`,
      proposal,
      request,
    );
    if (isResponse(detail)) return detail;
    if (
      detail.candidateDigest !== item.candidateDigest ||
      detail.resourceId !== detail.proposedGrant.id ||
      detail.proposedGrant.participantId !== session.participantId ||
      detail.proposedGrant.privacyDomainIds.length !== 1 ||
      detail.proposedGrant.privacyDomainIds[0] !== session.privacyDomainId ||
      (detail.kind === 'assignment') !== 'principalId' in detail.proposedGrant
    )
      return safeProblem('PC-INTEGRATION-5001', request);
    fullApproval = {
      ...item,
      proposal: detail,
      stepUp: {
        actionIntentId: approvalDecisionAction.id,
        actionIntentDigest: approvalDecisionAction.digest,
        resourceId: item.approvalRequestId.slice(-36),
        resourceDigest: digest({
          actionIntentId: approvalDecisionAction.id,
          approvalRequestId: item.approvalRequestId,
          candidateDigest: item.candidateDigest,
          expectedRevision: item.revision,
          decision: 'APPROVE',
        }),
      },
    };
  }
  if (detailId && fullApproval)
    return NextResponse.json(
      {
        actor: {
          role: session.role,
          sessionId: session.sessionId,
          principalId: session.principalId,
          participantId: session.participantId,
          privacyDomainId: session.privacyDomainId,
          contextEpoch: session.contextEpoch,
        },
        approval: fullApproval,
      },
      { headers: noStore },
    );
  const page =
    session.contextMode === 'PLATFORM' || read === 'context' || read === 'resource'
      ? {
          approvals: fullApproval ? [fullApproval] : [],
          nextCursor: null,
          completeness: fullApproval ? 'COMPLETE' : 'UNKNOWN',
        }
      : read === 'approvals'
        ? await readGrantApprovalList(runtime, session, request, cursor, sessionContextMs)
        : await readApprovalSummaries(runtime, session, request, 'grant', cursor);
  if (isResponse(page)) return page;
  const approvals = page.approvals;
  const effect = grantId
    ? await ownerRead(
        runtime,
        session,
        `${kind.data}s/${grantId}`,
        readback,
        request,
        read === 'resource' && kind.data === 'assignment' ? grantId : undefined,
      )
    : undefined;
  if (isResponse(effect)) return effect;
  if (effect && !grantReadMatches(effect, grantId!, kind.data, session))
    return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json(
    {
      actor: {
        role: session.role,
        sessionId: session.sessionId,
        principalId: session.principalId,
        participantId: session.participantId,
        privacyDomainId: session.privacyDomainId,
        contextEpoch: session.contextEpoch,
      },
      approvals,
      approvalsLoaded:
        read === 'context' || read === 'resource'
          ? false
          : session.contextMode !== 'PLATFORM' || !!selectedApproval,
      ...(effect ? { effect } : {}),
      nextCursor: page.nextCursor,
      completeness: page.completeness,
    },
    { headers: noStore },
  );
}

export async function mutateGrantWorkbench(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-AUTH-0005', request);
  if (!sameOrigin(request) || !hasJsonContentType(request.headers.get('content-type')))
    return safeProblem('PC-AUTH-0002', request);
  const session = await admittedGrantSession(runtime, request);
  if (!session || isResponse(session)) return session ?? safeProblem('PC-AUTH-0005', request);
  let raw = await readPublicCommand(request, 73728);
  const memberRole = memberRolePreview.safeParse(raw);
  if (memberRole.success) {
    if (session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
      return safeProblem('PC-AUTH-0005', request);
    const response = await localOwnerFetch(
      `${runtime.identityUrl}/internal/v1/local/participant-role-assignments/preview`,
      {
        method: 'POST',
        cache: 'no-store',
        signal: request.signal,
        headers: {
          'Authorization': `Bearer ${runtime.identityToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          sessionToken: session.sessionToken,
          privacyDomainId: session.privacyDomainId,
          principalId: memberRole.data.principalId,
          roleId: memberRole.data.roleId,
        }),
      },
    ).catch(() => undefined);
    const result = await ownerJson(
      response,
      z.strictObject({ candidate: z.record(z.string(), z.unknown()) }),
      request,
    );
    if (isResponse(result)) return result;
    const { assignmentId, ...rawGrant } = result.candidate;
    const grant = grantRecord.safeParse(rawGrant);
    if (
      !grant.success ||
      !('principalId' in grant.data) ||
      assignmentId !== grant.data.id ||
      grant.data.principalId !== memberRole.data.principalId ||
      grant.data.roleId !== `urn:openpc:role:${memberRole.data.roleId}` ||
      grant.data.participantId !== session.participantId ||
      grant.data.privacyDomainIds[0] !== session.privacyDomainId
    )
      return safeProblem('PC-INTEGRATION-5001', request);
    const base = {
      kind: 'assignment' as const,
      mutation: 'CREATE' as const,
      proposedGrant: grant.data,
    };
    const value = reviewSchema.parse({
      ...base,
      version: 1,
      ...newReviewLifetime(),
      sessionId: session.sessionId,
      principalId: session.principalId,
      contextEpoch: session.contextEpoch,
      expectedRevision: '0',
      reason: memberRole.data.reason,
      candidateDigest: digest(candidate(base)),
      idempotencyKey: `grant-workbench-${responseIds().requestId}`,
    });
    return NextResponse.json(responseReview(value, runtime), {
      status: 201,
      headers: noStore,
    });
  }
  let pendingSelection: Awaited<ReturnType<typeof readPendingAdministrator>> | undefined;
  const pending = z
    .strictObject({
      command: z.literal('PREVIEW_PENDING_ASSIGNMENT'),
      approvalRequestId: uuidSchema,
      principalId: uuidSchema,
      reason,
      resourceReservationId: z.uuidv7().optional(),
    })
    .safeParse(raw);
  if (pending.success) {
    const selected = await readPendingAdministrator(
      runtime,
      session,
      request,
      pending.data.approvalRequestId,
      pending.data.principalId,
    );
    if (isResponse(selected)) return selected;
    pendingSelection = selected;
    const admin = selected.administrator,
      scope = admin.usable;
    if (BigInt(scope.validFromNs) % 1000000n !== 0n || BigInt(scope.validUntilNs) % 1000000n !== 0n)
      return safeProblem('PC-DATA-6007', request);
    raw = {
      command: 'PREVIEW_ASSIGN',
      assignmentId: admin.assignmentId,
      principalId: admin.principalId,
      authorityEnvelopeId: admin.envelopeId,
      roleId: `urn:openpc:role:${admin.roleId}`,
      actionIntentIds: scope.administration.actionIntentIds,
      resourceIds: scope.administration.resourceIds,
      riskClasses: scope.administration.riskClasses,
      capabilityIds: [],
      validFrom: new Date(Number(BigInt(scope.validFromNs) / 1000000n)).toISOString(),
      validUntil: new Date(Number(BigInt(scope.validUntilNs) / 1000000n)).toISOString(),
      makerCheckerRequired: true,
      stepUpRequired: true,
      onwardDelegationDepth: 0,
      reason: pending.data.reason,
      resourceReservationId: pending.data.resourceReservationId,
    };
  }
  const previewInput = preview.safeParse(raw);
  if (previewInput.success) {
    if (session.contextMode === 'PLATFORM' && session.role !== 'operator')
      return safeProblem('PC-AUTH-0005', request);
    if (session.contextMode === 'PLATFORM' && !pendingSelection)
      return safeProblem('PC-AUTH-0005', request);
    const value = await previewReview(previewInput.data, runtime, session, request);
    if (isResponse(value)) return value;
    if (pendingSelection && !isResponse(pendingSelection)) {
      value.platformScopeReplacementId = pendingSelection.plan.replacementId;
      value.checkerPrincipalId = pendingSelection.checkerPrincipalId;
    }
    return NextResponse.json(responseReview(value, runtime), {
      status: 201,
      headers: noStore,
    });
  }

  const approved = approveInput.safeParse(raw);
  if (approved.success) {
    if (session.contextMode === 'PLATFORM' && session.role !== 'viewer')
      return safeProblem('PC-AUTH-0005', request);
    const current = await approval(runtime, session, approved.data.approvalRequestId, request);
    if (isResponse(current)) return current;
    if (
      current.candidateDigest !== approved.data.candidateDigest ||
      current.makerSubjectRef === `urn:openpc:resource:${session.principalId}` ||
      (current.checkerSubjectRef !== null &&
        current.checkerSubjectRef !== `urn:openpc:resource:${session.principalId}`)
    )
      return safeProblem('PC-DATA-6007', request);
    const detail = await ownerRead(
      runtime,
      session,
      `grant-proposals/${encodeURIComponent(current.candidateDigest)}?approvalRequestId=${approved.data.approvalRequestId}`,
      proposal,
      request,
    );
    if (isResponse(detail)) return detail;
    if (Date.parse(detail.expiresAt) <= Date.now()) return safeProblem('PC-DATA-6007', request);
    return approveGovernanceRequest(runtime, session, approved.data.approvalRequestId, request, {
      allowUnassignedChecker: session.contextMode === 'PARTICIPANT',
    });
  }
  const token = tokenInput.safeParse(raw);
  if (!token.success) return safeProblem('PC-DATA-6004', request);
  if (session.contextMode === 'PLATFORM' && session.role !== 'operator')
    return safeProblem('PC-AUTH-0005', request);
  const value = openReview(token.data.reviewToken, runtime, session);
  if (!value) return safeProblem('PC-DATA-6007', request);
  if (
    session.contextMode === 'PLATFORM' &&
    (!value.platformScopeReplacementId ||
      !value.checkerPrincipalId ||
      value.kind !== 'assignment' ||
      value.mutation !== 'CREATE')
  )
    return safeProblem('PC-AUTH-0005', request);
  if (token.data.command === 'SUBMIT') {
    const staged = await writeGrant(
      runtime,
      session,
      value,
      '00000000-0000-7000-8000-000000000000',
    );
    if (staged?.status !== 403) {
      await logOwnerFailure(`grant-proposal-stage-${value.kind}-${value.proposedGrant.id}`, staged);
      return ownerFailure(staged, request);
    }
    // A denial alone does not prove staging; confirm the exact immutable proposal through its owner.
    const detail = await ownerRead(
      runtime,
      session,
      `grant-proposals/${encodeURIComponent(value.candidateDigest)}`,
      proposal,
      request,
    );
    if (isResponse(detail)) return detail;
    if (
      detail.expectedRevision !== value.expectedRevision ||
      digest(detail.proposedGrant) !== digest(value.proposedGrant)
    )
      return safeProblem('PC-DATA-6007', request);
    const csrfToken = await csrf(runtime, session, approvalCreateAction.id);
    if (!csrfToken) return safeProblem('PC-AUTH-0005', request);
    const response = await fetch(`${runtime.publicApiUrl}/api/v1/approval-requests`, {
      method: 'POST',
      cache: 'no-store',
      headers: {
        ...publicHeaders(runtime, session),
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
        'Idempotency-Key': `${value.idempotencyKey}-request`,
        'X-OpenPC-Action-Intent-Digest': approvalCreateAction.digest,
        'OpenPC-Action-Intent-Digest': approvalCreateAction.digest,
      },
      body: JSON.stringify({
        actionIntentId: approvalCreateAction.id,
        actionIntentDigest: approvalCreateAction.digest,
        candidateDigest: value.candidateDigest,
        resourceReservationId: value.resourceReservationId,
        makerSubjectRef: `urn:openpc:resource:${session.principalId}`,
        checkerSubjectRef: value.checkerPrincipalId
          ? `urn:openpc:resource:${value.checkerPrincipalId}`
          : session.contextMode === 'PLATFORM'
            ? `urn:openpc:resource:${checkerPrincipalId}`
            : null,
        reason: value.reason,
      }),
    }).catch(() => undefined);
    const operation = await ownerJson(response, publicOperationSchema, request);
    if (isResponse(operation)) return operation;
    const current = await approval(runtime, session, operation.resourceRef.slice(-36), request);
    if (isResponse(current)) return current;
    if (current.candidateDigest !== value.candidateDigest)
      return safeProblem('PC-INTEGRATION-5001', request);
    return NextResponse.json(
      { ...responseReview(value, runtime), operation, approval: current },
      { status: 202, headers: noStore },
    );
  }
  const current = await approval(runtime, session, token.data.approvalRequestId, request);
  if (isResponse(current)) return current;
  if (
    current.state !== 'APPROVED' ||
    current.candidateDigest !== value.candidateDigest ||
    current.makerSubjectRef !== `urn:openpc:resource:${session.principalId}`
  )
    return safeProblem('PC-DATA-6007', request);
  const response = await writeGrant(runtime, session, value, token.data.approvalRequestId);
  // A lost transport response cannot establish whether the durable mutation committed.
  if (!response || (token.data.simulateResponseLoss === true && response.ok))
    return NextResponse.json(
      {
        truthState: 'WRITE_AMBIGUITY',
        grantId: value.proposedGrant.id,
        kind: value.kind,
        reconciliation: 'READ_AUTHORITATIVE_EFFECT',
      },
      { status: 202, headers: noStore },
    );
  if (!response.ok) return ownerFailure(response, request);
  if (value.mutation === 'REVOKE') {
    const result = await ownerJson(
      response,
      z.object({ newEpoch: revision, reauthenticationRequired: z.boolean().optional() }).strict(),
      request,
    );
    if (isResponse(result)) return result;
    return NextResponse.json(
      {
        ...result,
        kind: value.kind,
        grantId: value.proposedGrant.id,
        reauthenticationRequired:
          result.reauthenticationRequired ??
          ('principalId' in value.proposedGrant
            ? value.proposedGrant.principalId
            : value.proposedGrant.granteeId) === session.principalId,
        truthState: 'SUCCESS',
        reconciliation: 'READ_AUTHORITATIVE_EFFECT',
      },
      { status: 202, headers: noStore },
    );
  }
  const result = await ownerRead(
    runtime,
    session,
    `${value.kind}s/${value.proposedGrant.id}`,
    readback,
    request,
  );
  if (isResponse(result)) return result;
  if (!grantReadMatches(result, value.proposedGrant.id, value.kind, session))
    return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json({ ...result, truthState: 'SUCCESS' }, { status: 202, headers: noStore });
}

const originalGrantSelector = z
  .strictObject({
    principalId: uuidSchema,
    participantId: uuidSchema,
    privacyDomainId: uuidSchema,
    phase: z.enum(['SUBMIT', 'APPROVE', 'COMMIT']),
    kind: grantKinds,
    mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
    grantId: uuidSchema,
    candidateDigest: digestSchema,
    expectedRevision: revision.refine(
      (value) => /^(0|[1-9][0-9]{0,19})$/u.test(value) && BigInt(value) <= 18446744073709551615n,
    ),
    approvalRequestId: uuidSchema.optional(),
  })
  .refine((value) => value.phase === 'SUBMIT' || !!value.approvalRequestId);
export type GrantOriginalSelector = z.infer<typeof originalGrantSelector>;
export type GrantOriginalObservation = {
  selector: GrantOriginalSelector;
  outcome: 'CONSUMED' | 'APPROVED' | 'UNRESOLVED';
  candidateState: string;
  approvalState?: string;
  reviewStatus?: ApprovalReviewStatus;
  historicalApproval?: { approvalRequestId: string; state: string; candidateDigest: string };
  proposal?: z.infer<typeof proposal>;
  currentGrant?: z.infer<typeof readback>;
  restoredReview?: import('../../../../lib/workbench-shared/components/grant-workflow-contract').GrantReview;
};
function grantReadMatches(
  value: z.infer<typeof readback>,
  id: string,
  kind: z.infer<typeof grantKinds>,
  session: IdentitySession,
) {
  return (
    value.effect.id === id &&
    (kind === 'assignment') === 'principalId' in value.effect &&
    value.effect.participantId === session.participantId &&
    value.effect.privacyDomainIds.length === 1 &&
    value.effect.privacyDomainIds[0] === session.privacyDomainId
  );
}
function rawGrantSessionBinding(session: IdentitySession) {
  return digest([
    session.sessionId,
    session.principalId,
    session.participantId,
    session.contextMode,
    session.privacyDomainId ?? null,
    session.contextEpoch,
    session.role,
  ]);
}
async function readOriginalGrant(
  runtime: LocalConfig,
  session: IdentitySession,
  rawSession: IdentitySession,
  request: NextRequest,
) {
  const query = z
    .strictObject({
      mode: z.literal('platform-handoff').optional(),
      originalPrincipalId: uuidSchema,
      originalParticipantId: uuidSchema,
      originalPrivacyDomainId: uuidSchema,
      originalPhase: originalGrantSelector.shape.phase,
      originalKind: grantKinds,
      originalMutation: originalGrantSelector.shape.mutation,
      originalGrantId: uuidSchema,
      originalCandidateDigest: digestSchema,
      originalRevision: originalGrantSelector.shape.expectedRevision,
      originalApprovalRequestId: uuidSchema.optional(),
    })
    .safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (
    !query.success ||
    [...request.nextUrl.searchParams.keys()].length !==
      new Set(request.nextUrl.searchParams.keys()).size
  )
    return safeProblem('PC-DATA-6004', request);
  const q = query.data;
  const parsed = originalGrantSelector.safeParse({
    principalId: q.originalPrincipalId,
    participantId: q.originalParticipantId,
    privacyDomainId: q.originalPrivacyDomainId,
    phase: q.originalPhase,
    kind: q.originalKind,
    mutation: q.originalMutation,
    grantId: q.originalGrantId,
    candidateDigest: q.originalCandidateDigest,
    expectedRevision: q.originalRevision,
    ...(q.originalApprovalRequestId ? { approvalRequestId: q.originalApprovalRequestId } : {}),
  });
  if (!parsed.success) return safeProblem('PC-DATA-6004', request);
  const selected = parsed.data;
  if (
    selected.principalId !== session.principalId ||
    selected.participantId !== session.participantId ||
    selected.privacyDomainId !== session.privacyDomainId ||
    (session.contextMode === 'PLATFORM' && selected.kind !== 'assignment')
  )
    return safeProblem('PC-AUTH-0005', request);
  const detail = await ownerJson(
    await localOwnerFetch(
      `${runtime.publicApiUrl}/v1/participants/${session.participantId}/grant-proposals/${encodeURIComponent(selected.candidateDigest)}${selected.approvalRequestId ? `?approvalRequestId=${selected.approvalRequestId}` : ''}`,
      {
        cache: 'no-store',
        signal: request.signal,
        headers: {
          ...publicHeaders(runtime, session),
          Authorization: `Bearer ${session.sessionToken}`,
        },
      },
    ).catch(() => undefined),
    proposal,
    request,
  );
  if (isResponse(detail)) return detail;
  if (
    detail.candidateDigest !== selected.candidateDigest ||
    detail.resourceId !== selected.grantId ||
    detail.kind !== selected.kind ||
    detail.mutation !== selected.mutation ||
    detail.expectedRevision !== selected.expectedRevision ||
    !grantReadMatches(
      {
        effect: detail.proposedGrant,
        revision: detail.expectedRevision,
        operationId: null,
      },
      selected.grantId,
      selected.kind,
      session,
    ) ||
    digest(
      candidate({
        kind: detail.kind,
        mutation: detail.mutation,
        expectedRevision: detail.expectedRevision,
        previousScopeDigest: detail.previousScopeDigest,
        proposedGrant: detail.proposedGrant,
      }),
    ) !== selected.candidateDigest
  )
    return safeProblem('PC-INTEGRATION-5001', request);
  let approvalState: string | undefined;
  let reviewStatus: ApprovalReviewStatus | undefined;
  let historicalApproval: GrantOriginalObservation['historicalApproval'];
  let restoredReview: GrantOriginalObservation['restoredReview'];
  let approvedByCurrentChecker = false;
  let pendingApproval: unknown;
  if (selected.approvalRequestId) {
    const current = await approval(runtime, session, selected.approvalRequestId, request);
    if (isResponse(current)) return current;
    if (
      current.approvalRequestId !== `urn:openpc:resource:${selected.approvalRequestId}` ||
      current.candidateDigest !== selected.candidateDigest ||
      current.actionIntentId !== grantAction(detail).id ||
      current.makerSubjectRef === current.checkerSubjectRef ||
      (selected.phase === 'APPROVE'
        ? current.makerSubjectRef === `urn:openpc:resource:${session.principalId}` ||
          (current.checkerSubjectRef !== null &&
            current.checkerSubjectRef !== `urn:openpc:resource:${session.principalId}`)
        : current.makerSubjectRef !== `urn:openpc:resource:${session.principalId}`)
    )
      return safeProblem('PC-INTEGRATION-5001', request);
    // Foundation renewal and actor-bound review restoration belong to assignment
    // creation. Other grant commands retain their authorized proposal/approval
    // observation; the candidate endpoint does not disclose those families.
    if (selected.kind === 'assignment' && selected.mutation === 'CREATE') {
      const ownerCandidate = await readGrantApprovalCandidate(
        runtime,
        session,
        selected.approvalRequestId,
        request,
      );
      if (isResponse(ownerCandidate)) return ownerCandidate;
      if (
        ownerCandidate.candidateDigest !== selected.candidateDigest ||
        ownerCandidate.resourceRef !== `urn:openpc:resource:${selected.grantId}` ||
        ownerCandidate.attemptId !== detail.attemptId
      )
        return safeProblem('PC-INTEGRATION-5001', request);
      reviewStatus = ownerCandidate.reviewStatus;
      if (
        selected.phase === 'COMMIT' &&
        current.state === 'APPROVED' &&
        session.contextMode === 'PARTICIPANT' &&
        session.role === 'operator'
      ) {
        restoredReview = restoreCurrentGrantReview(
          runtime,
          session,
          detail,
          ownerCandidate,
          selected.approvalRequestId,
        );
      }
      if (ownerCandidate.predecessorApprovalRef) {
        const previous = await approval(
          runtime,
          session,
          ownerCandidate.predecessorApprovalRef.slice(-36),
          request,
        );
        if (isResponse(previous)) return previous;
        if (previous.candidateDigest !== selected.candidateDigest)
          return safeProblem('PC-INTEGRATION-5001', request);
        historicalApproval = {
          approvalRequestId: previous.approvalRequestId,
          state: previous.state,
          candidateDigest: previous.candidateDigest,
        };
      }
    }
    approvalState = current.state;
    approvedByCurrentChecker =
      selected.phase === 'APPROVE' &&
      current.state === 'APPROVED' &&
      current.checkerSubjectRef === `urn:openpc:resource:${session.principalId}`;
    if (selected.phase === 'APPROVE' && current.state === 'REQUESTED') {
      pendingApproval = {
        ...current,
        proposal: detail,
        stepUp: {
          actionIntentId: approvalDecisionAction.id,
          actionIntentDigest: approvalDecisionAction.digest,
          resourceId: selected.approvalRequestId,
          resourceDigest: digest({
            actionIntentId: approvalDecisionAction.id,
            approvalRequestId: current.approvalRequestId,
            candidateDigest: current.candidateDigest,
            expectedRevision: current.revision,
            decision: 'APPROVE',
          }),
        },
      };
    }
  }
  const observation: GrantOriginalObservation = {
    selector: selected,
    outcome:
      detail.state === 'CONSUMED'
        ? 'CONSUMED'
        : approvedByCurrentChecker
          ? 'APPROVED'
          : 'UNRESOLVED',
    candidateState: [
      'PROPOSED',
      'APPROVAL_REQUESTED',
      'APPROVED',
      'CONSUMED',
      'CANCELLED',
      'EXPIRED',
    ].includes(detail.state)
      ? detail.state
      : 'UNKNOWN',
    ...(approvalState ? { approvalState } : {}),
    ...(reviewStatus ? { reviewStatus, proposal: detail } : {}),
    ...(historicalApproval ? { historicalApproval } : {}),
    ...(restoredReview ? { restoredReview } : {}),
  };
  if (detail.state === 'CONSUMED' || selected.mutation === 'REVOKE') {
    const head = await ownerRead(
      runtime,
      session,
      `${selected.kind}s/${selected.grantId}`,
      readback,
      request,
    );
    if (isResponse(head)) return head;
    if (!grantReadMatches(head, selected.grantId, selected.kind, session))
      return safeProblem('PC-INTEGRATION-5001', request);
    observation.currentGrant = head;
  }
  // Platform privacy was supplied by the actual handoff owner. Fence the raw
  // Identity session, not that derived scope, after every native read completes.
  const current = await authenticated(request, runtime);
  if (
    request.signal.aborted ||
    !current ||
    rawGrantSessionBinding(current) !== rawGrantSessionBinding(rawSession)
  )
    return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(
    {
      actor: {
        role: session.role,
        sessionId: session.sessionId,
        principalId: session.principalId,
        participantId: session.participantId,
        privacyDomainId: session.privacyDomainId,
        contextEpoch: session.contextEpoch,
      },
      original: observation,
      approvals: pendingApproval ? [pendingApproval] : [],
      nextCursor: null,
      approvalsLoaded: false,
    },
    { headers: noStore },
  );
}
