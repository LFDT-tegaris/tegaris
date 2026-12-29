import { describeAbiEvents } from '../../../../../../../services/control-api/src/configuration/contract-abi/event-catalogue';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import {
  importPlatformAbiSchema,
  createPlatformContractSchema,
  createPlatformVersionSchema,
  createPlatformAllocationSchema,
  changePlatformAllocationSchema,
} from '../../../../../../../services/control-api/src/configuration/platform-contract-catalogue/contracts';
import { approvalCandidateResponseSchema } from '../../../../../../../services/module-registry/src/approval-candidate-contract';
import { platformSession } from '../local-rpc-access-workbench';
import { foundationPolicyWorkbench } from '../local-foundation-policy';
import {
  authenticated,
  localOwnerFetch,
  localRuntimeConfig,
  openBffPayload,
  readPublicCommand,
  safeProblem,
  sameOrigin,
  sealBffPayload,
} from '../local-runtime';
import {
  approvalCreateAction,
  approvalDecisionAction,
  approvalPageSchema,
  approvalSchema,
  approveGovernanceRequest,
  csrf,
  digest,
  isResponse,
  ownerJson,
  publicHeaders,
  publicOperationSchema,
  urnSchema,
} from '../local-governance-api';
import { transactionOperation } from '../transaction-workbench-contract';

const kinds = z.enum([
  'contracts',
  'abi-artifacts',
  'contract-versions',
  'contract-allocations',
  'contract-allocation-changes',
]);
const uuid = z.uuidv7();
const hash = z.string().regex(/^sha256:[a-f0-9]{64}$/u);
const schemas = {
  'contracts': createPlatformContractSchema,
  'abi-artifacts': importPlatformAbiSchema,
  'contract-versions': createPlatformVersionSchema,
  'contract-allocations': createPlatformAllocationSchema,
  'contract-allocation-changes': changePlatformAllocationSchema,
};
const actions = {
  'contracts': transactionOperation('contract-asset'),
  'abi-artifacts': transactionOperation('contract-abi'),
  'contract-versions': transactionOperation('contract-binding'),
  'contract-allocations': transactionOperation('contract-binding'),
  'contract-allocation-changes': transactionOperation('contract-binding'),
};
const readInput = z.discriminatedUnion('view', [
  z.strictObject({
    view: z.literal('list'),
    kind: kinds,
    afterId: uuid.optional(),
    platformContractId: uuid.optional(),
    anchorVersionId: uuid.optional(),
    q: z.string().max(160).optional(),
  }),
  z.strictObject({ view: z.literal('detail'), kind: kinds, id: uuid }),
  z.strictObject({ view: z.literal('review'), id: uuid }),
  z.strictObject({ view: z.literal('settings') }),
  z.strictObject({
    view: z.literal('adoption'),
    id: uuid,
    participant: uuid,
    privacy: uuid,
    afterId: uuid.optional(),
  }),
]);
const commandInput = z.discriminatedUnion('command', [
  z.strictObject({
    command: z.literal('PROPOSE'),
    kind: kinds,
    key: uuid,
    revision: z.number().int().positive(),
    fields: z.record(z.string(), z.unknown()),
  }),
  z.strictObject({
    command: z.enum(['REQUEST', 'RECONCILE']),
    original: z.string(),
    checker: uuid,
  }),
  z.strictObject({ command: z.enum(['APPROVE', 'EXECUTE']), id: uuid }),
]);
const originalSchema = z.strictObject({
  actor: hash,
  root: z.uuid(),
  key: uuid,
  candidateDigest: hash,
  revision: z.number().int().positive(),
});
const urn = (id: string) => `urn:openpc:resource:${id}`;

async function context(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  const current = runtime && (await authenticated(request, runtime));
  if (!runtime || !current) return safeProblem('PC-AUTH-0005', request);
  const scoped = await platformSession(runtime, current, request);
  if (!scoped || isResponse(scoped)) return safeProblem('PC-AUTH-0005', request);
  const session = scoped;
  const config = runtime;
  const headers = new Headers(request.headers);
  headers.set('Content-Type', 'application/json');
  headers.delete('Content-Length');
  headers.set('Origin', new URL(runtime.publicApiUrl).protocol + '//' + headers.get('Host'));
  const foundation = await foundationPolicyWorkbench(
    new NextRequest(request.url, {
      method: 'POST',
      headers,
      body: JSON.stringify({ command: 'READ' }),
      signal: request.signal,
    }),
  );
  const policy = z
    .object({
      platformContextId: z.uuid(),
      state: z.literal('ACTIVE'),
      revision: z.number(),
      mutations: z.array(z.object({ operation: z.string(), action: z.string() })),
    })
    .safeParse(foundation.ok ? await foundation.json() : undefined);
  if (!policy.success) return safeProblem('PC-AUTH-0005', request);
  const actorBinding = (actor: typeof current) =>
    digest([
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.contextEpoch,
      actor.sessionToken,
    ]);
  const actor = actorBinding(current);
  async function sameActor() {
    const observed = await authenticated(request, config);
    return observed?.contextMode === 'PLATFORM' && actorBinding(observed) === actor;
  }
  async function owner(path: string, body?: Record<string, unknown>, key?: string) {
    const token =
      body && (await csrf(config, session, String(body.actionIntentId), request.signal));
    if (body && (!token || !(await sameActor()))) return undefined;
    return localOwnerFetch(config.publicApiUrl + '/api/v1/' + path, {
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(30000)]),
      headers: {
        ...publicHeaders(config, session),
        ...(body && token
          ? {
              'Content-Type': 'application/json',
              'X-CSRF-Token': token,
              'Idempotency-Key': key!,
              'X-OpenPC-Action-Intent-Digest': String(body.actionIntentDigest),
            }
          : {}),
      },
      ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
    }).catch(() => undefined);
  }
  return { runtime, session, actor, policy: policy.data, sameActor, owner };
}
type Context = Exclude<Awaited<ReturnType<typeof context>>, Response>;
async function selectedReview(request: NextRequest, scope: Context, id: string) {
  const path = 'approval-requests/' + encodeURIComponent(urn(id));
  const [requestRead, candidateRead] = await Promise.all([
    scope.owner(path),
    scope.owner(path + '/candidate'),
  ]);
  const approval = await ownerJson(requestRead, approvalSchema, request);
  const candidate = await ownerJson(candidateRead, approvalCandidateResponseSchema, request);
  if (isResponse(approval)) return approval;
  if (isResponse(candidate)) return candidate;
  const matches = kinds.options.flatMap((kind) => {
    const parsed = schemas[kind].safeParse(candidate.candidate);
    return parsed.success && actions[kind].actionIntentId === candidate.actionIntentId
      ? [{ kind, body: parsed.data }]
      : [];
  });
  const match = matches[0];
  const maker = approval.makerSubjectRef === urn(scope.session.principalId);
  const checker = approval.checkerSubjectRef === urn(scope.session.principalId);
  if (
    matches.length !== 1 ||
    !match ||
    (!maker && !checker) ||
    !approval.checkerSubjectRef ||
    approval.makerSubjectRef === approval.checkerSubjectRef ||
    approval.approvalRequestId !== urn(id) ||
    candidate.approvalRequestId !== urn(id) ||
    approval.candidateDigest !== candidate.candidateDigest ||
    digest(match.body) !== candidate.candidateDigest ||
    match.body.platformContextId !== scope.policy.platformContextId ||
    !match.body.resourceId ||
    candidate.resourceRef !== urn(match.body.resourceId) ||
    candidate.expectedRevision !== '0'
  )
    return safeProblem('PC-AUTH-0005', request);
  let assignment: Record<string, unknown> | undefined;
  let assignmentStale = false;
  if (match.kind === 'contract-allocation-changes') {
    const change = changePlatformAllocationSchema.parse(match.body);
    const params = new URLSearchParams({ platformContextId: scope.policy.platformContextId });
    const result = await ownerJson(
      await scope.owner(
        'platform/contract-allocations/' +
          encodeURIComponent(urn(change.allocationId)) +
          '?' +
          params,
      ),
      z.record(z.string(), z.unknown()),
      request,
    );
    if (isResponse(result)) return result;
    if (result.allocation_id !== change.allocationId) return safeProblem('PC-DATA-6007', request);
    assignmentStale =
      candidate.state !== 'CONSUMED' && result.revision !== change.expectedAllocationRevision;
    assignment = result;
  }
  return { ...match, maker, checker, approval, candidate, assignment, assignmentStale };
}

export async function GET(request: NextRequest) {
  const parsed = readInput.safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!parsed.success || request.nextUrl.searchParams.size !== Object.keys(parsed.data).length)
    return safeProblem('PC-DATA-6004', request);
  const scope = await context(request);
  if (isResponse(scope)) return scope;
  const query = parsed.data;
  let data: unknown;
  if (query.view === 'settings') {
    data = {
      checkers: scope.session.platformCheckers.filter(
        (x) => x.principalId !== scope.session.principalId,
      ),
      policy: scope.policy,
    };
  } else if (query.view === 'review') {
    const review = await selectedReview(request, scope, query.id);
    if (isResponse(review)) return review;
    const { body, approval, candidate, kind, maker, checker, assignment, assignmentStale } = review;
    const step = assignmentStale
      ? null
      : checker && approval.state === 'REQUESTED'
        ? {
            actionIntentId: approvalDecisionAction.id,
            actionIntentDigest: approvalDecisionAction.digest,
            resourceId: query.id,
            resourceDigest: digest({
              actionIntentId: approvalDecisionAction.id,
              approvalRequestId: approval.approvalRequestId,
              candidateDigest: candidate.candidateDigest,
              expectedRevision: approval.revision,
              decision: 'APPROVE',
            }),
          }
        : maker &&
            candidate.approvalUsable &&
            candidate.makerSessionMatches &&
            approval.state === 'APPROVED' &&
            candidate.businessIdempotencyKey
          ? {
              actionIntentId: body.actionIntentId,
              actionIntentDigest: body.actionIntentDigest,
              resourceId: body.resourceId!,
              resourceDigest: candidate.candidateDigest,
            }
          : null;
    data = {
      kind,
      approval,
      candidateDigest: candidate.candidateDigest,
      body,
      step,
      maker,
      checker,
      state: candidate.state,
      operationRef: candidate.operationRef,
      ...(assignment ? { assignment, assignmentStale } : {}),
    };
  } else {
    const params = new URLSearchParams({ platformContextId: scope.policy.platformContextId });
    let path: string;
    if (query.view === 'adoption') {
      params.set('recipientParticipantId', query.participant);
      params.set('recipientPrivacyDomainId', query.privacy);
      if (query.afterId) params.set('afterId', query.afterId);
      path = 'contract-versions/' + encodeURIComponent(urn(query.id)) + '/adoption-candidates';
    } else if (query.view === 'detail') {
      path = query.kind + '/' + encodeURIComponent(urn(query.id));
    } else {
      path = query.kind;
      if (
        query.platformContractId &&
        !['contract-versions', 'contract-allocations'].includes(query.kind)
      )
        return safeProblem('PC-DATA-6004', request);
      if (
        query.anchorVersionId &&
        (!query.platformContractId || query.kind !== 'contract-versions')
      )
        return safeProblem('PC-DATA-6004', request);
      if (query.platformContractId) params.set('platformContractId', query.platformContractId);
      if (query.anchorVersionId) params.set('anchorVersionId', query.anchorVersionId);
      if (query.q) params.set('q', query.q);
      if (query.afterId) params.set('afterId', query.afterId);
    }
    const response = await scope.owner('platform/' + path + '?' + params);
    const ownerData = await ownerJson(response, z.record(z.string(), z.unknown()), request);
    if (isResponse(ownerData)) return ownerData;
    data = ownerData;
    if (query.view === 'detail' && query.kind === 'abi-artifacts') {
      const abi = z.array(z.unknown()).safeParse(ownerData.canonical_abi);
      if (!abi.success) return safeProblem('PC-INTEGRATION-5001', request);
      try {
        data = { ...ownerData, event_descriptors: describeAbiEvents(abi.data) };
      } catch {
        return safeProblem('PC-INTEGRATION-5001', request);
      }
    }
  }
  if (!(await scope.sameActor())) return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(
    { data, actor: scope.actor },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) return safeProblem('PC-AUTH-0002', request);
  const parsed = commandInput.safeParse(await readPublicCommand(request, 4 * 1024 * 1024));
  if (!parsed.success) return safeProblem('PC-DATA-6004', request);
  const scope = await context(request);
  if (isResponse(scope)) return scope;
  const input = parsed.data;
  if (input.command === 'PROPOSE') {
    const action = actions[input.kind];
    const candidate = schemas[input.kind].safeParse({
      ...input.fields,
      resourceId: input.key,
      platformContextId: scope.policy.platformContextId,
      actionIntentId: action.actionIntentId,
      actionIntentDigest: action.actionIntentDigest,
    });
    if (!candidate.success || input.revision !== scope.policy.revision) {
      const rejected = safeProblem('PC-DATA-6004', request);
      rejected.headers.set('X-OpenPC-Proposal-Dispatched', 'false');
      return rejected;
    }
    const key = `platform-catalogue-${input.key}`;
    const candidateDigest = digest(candidate.data);
    const proposal = await ownerJson(
      await scope.owner('platform/' + input.kind + '/proposals', candidate.data, key),
      z.object({ resourceRef: urnSchema, candidateDigest: hash }),
      request,
    );
    if (isResponse(proposal)) return proposal;
    if (proposal.resourceRef !== urn(input.key) || proposal.candidateDigest !== candidateDigest)
      return safeProblem('PC-INTEGRATION-5001', request);
    const original = sealBffPayload(
      {
        actor: scope.actor,
        root: scope.policy.platformContextId,
        key: input.key,
        candidateDigest,
        revision: scope.policy.revision,
      },
      scope.runtime.cookieKey,
      'platform-catalogue-review',
    );
    return NextResponse.json({ original });
  }
  if ('original' in input) {
    const original = originalSchema.safeParse(
      openBffPayload(input.original, scope.runtime.cookieKey, 'platform-catalogue-review'),
    );
    if (
      !original.success ||
      original.data.actor !== scope.actor ||
      original.data.root !== scope.policy.platformContextId ||
      original.data.revision !== scope.policy.revision ||
      input.checker === scope.session.principalId ||
      !scope.session.platformCheckers.some((checker) => checker.principalId === input.checker)
    )
      return safeProblem('PC-AUTH-0005', request);
    if (input.command === 'RECONCILE') {
      const query = new URLSearchParams({
        filter: `candidateDigest:eq:${original.data.candidateDigest}`,
        limit: '50',
      });
      const page = await ownerJson(
        await scope.owner('approval-requests?' + query),
        approvalPageSchema,
        request,
      );
      if (isResponse(page)) return page;
      if (
        page.completeness !== 'COMPLETE' ||
        page.nextCursor !== null ||
        page.total !== String(page.items.length) ||
        page.items.length > 1
      )
        return safeProblem('PC-INTEGRATION-5001', request);
      const approval = page.items[0];
      if (
        !approval ||
        approval.candidateDigest !== original.data.candidateDigest ||
        approval.makerSubjectRef !== urn(scope.session.principalId) ||
        approval.checkerSubjectRef !== urn(input.checker) ||
        !(await scope.sameActor())
      )
        return safeProblem('PC-AUTH-0005', request);
      return NextResponse.json({ id: approval.approvalRequestId.slice(-36) });
    }
    const operation = await ownerJson(
      await scope.owner(
        'approval-requests',
        {
          actionIntentId: approvalCreateAction.id,
          actionIntentDigest: approvalCreateAction.digest,
          candidateDigest: original.data.candidateDigest,
          makerSubjectRef: urn(scope.session.principalId),
          checkerSubjectRef: urn(input.checker),
          reason: 'Review the exact Platform catalogue change.',
        },
        `platform-catalogue-${original.data.key}-request`,
      ),
      publicOperationSchema,
      request,
    );
    if (isResponse(operation)) return operation;
    return NextResponse.json({ id: operation.resourceRef.slice(-36) });
  }
  const review = await selectedReview(request, scope, input.id);
  if (isResponse(review)) return review;
  if (review.assignmentStale) return safeProblem('PC-DATA-6007', request);
  if (input.command === 'APPROVE' && review.checker && (await scope.sameActor()))
    return approveGovernanceRequest(scope.runtime, scope.session, input.id, request);
  if (
    input.command !== 'EXECUTE' ||
    !review.maker ||
    !review.candidate.approvalUsable ||
    !review.candidate.makerSessionMatches ||
    !review.candidate.businessIdempotencyKey
  )
    return safeProblem('PC-AUTH-0005', request);
  const result = await ownerJson(
    await scope.owner(
      'platform/' + review.kind,
      review.body,
      review.candidate.businessIdempotencyKey,
    ),
    publicOperationSchema,
    request,
  );
  if (isResponse(result)) return result;
  if (result.resourceRef !== review.candidate.resourceRef || result.state !== 'SUCCEEDED')
    return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json(result);
}
