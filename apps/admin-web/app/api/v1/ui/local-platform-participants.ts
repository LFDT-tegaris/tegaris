import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { platformSession } from './local-rpc-access-workbench';
import {
  authenticated,
  localRuntimeConfig,
  safeProblem,
  openBffPayload,
  sealBffPayload,
  hasCurrentStepUp,
} from './local-runtime';
import { digest, isResponse, ownerJson } from './local-governance-api';

const participant = z.object({
  participantId: z.uuid(),
  displayName: z.string(),
  state: z.string(),
  authorityEpoch: z.string(),
  rowVersion: z.string(),
});
const page = z.object({
  items: z.array(participant).max(25),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
  observedAt: z.string(),
});
const proposal = z.object({
  kind: z.enum(['CREATE', 'ROTATE', 'REVOKE']).default('CREATE'),
  relationship: z.enum(['MAKER', 'CHECKER', 'OBSERVER']),
  id: z.uuid(),
  participantId: z.uuid(),
  displayName: z.string(),
  candidateDigest: z.string(),
  state: z.string(),
  approvalRequestId: z.string().nullable(),
  approvalState: z.string().nullable(),
});
const proposalPage = z.object({
  items: z.array(proposal).max(25),
  nextCursor: z.string().nullable(),
});
const cursorPurpose = 'platform-participant-page:v1';
export async function readPlatformParticipants(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  const current = runtime && (await authenticated(request, runtime));
  if (!runtime || !current) return safeProblem('PC-AUTH-0005', request);
  const session = await platformSession(runtime, current, request);
  if (!session || isResponse(session)) return session ?? safeProblem('PC-AUTH-0005', request);
  const query = z
    .strictObject({
      kind: z.enum(['participants', 'requests', 'approvals']).default('participants'),
      participantId: z.uuid().optional(),
      search: z.string().trim().max(160).default(''),
      limit: z.coerce.number().int().min(1).max(25).default(25),
      state: z
        .enum([
          'ALL',
          'PROVISIONING',
          'ACTIVE',
          'SUSPENDED',
          'TRANSFER_PENDING',
          'REVOKED',
          'OFFBOARDED',
        ])
        .default('ALL'),
      cursor: z.string().max(4096).optional(),
    })
    .safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (
    !query.success ||
    [...request.nextUrl.searchParams.keys()].length !==
      new Set(request.nextUrl.searchParams.keys()).size
  )
    return safeProblem('PC-DATA-6004', request);
  const binding = digest({
    principal: session.principalId,
    session: session.sessionId,
    contextEpoch: session.contextEpoch,
    kind: query.data.kind,
    limit: query.data.limit,
    search: query.data.search,
    state: query.data.state,
  });
  let after: string | undefined;
  if (query.data.cursor) {
    const decoded = z
      .object({ binding: z.literal(binding), after: z.uuid() })
      .safeParse(openBffPayload(query.data.cursor, runtime.cookieKey, cursorPurpose));
    if (!decoded.success) return safeProblem('PC-AUTH-0005', request);
    after = decoded.data.after;
  }
  const headers = {
    'Authorization': `Bearer ${session.sessionToken}`,
    'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${session.privacyDomainId}`,
  };
  const parameters = new URLSearchParams({
    search: query.data.search,
    state: query.data.state,
    limit: String(query.data.limit),
    ...(after ? { after } : {}),
  });
  const path = query.data.participantId
    ? `/v1/participants/${query.data.participantId}`
    : query.data.kind !== 'participants'
      ? `/v1/participants/bootstrap-proposals?${new URLSearchParams({ search: query.data.search, approvalsOnly: query.data.kind === 'approvals' ? '1' : '0', limit: String(query.data.limit), ...(after ? { after } : {}) })}`
      : `/v1/participants?${parameters}`;
  const response = await fetch(`${runtime.publicApiUrl}${path}`, {
    cache: 'no-store',
    headers,
  }).catch(() => undefined);
  if (
    query.data.kind === 'participants' &&
    response &&
    [401, 403, 404].includes(response.status) &&
    !hasCurrentStepUp(session)
  ) {
    const fresh = await authenticated(request, runtime);
    if (
      !fresh ||
      fresh.sessionId !== current.sessionId ||
      fresh.contextEpoch !== current.contextEpoch
    )
      return safeProblem('PC-AUTH-0005', request);
    return NextResponse.json(
      {
        requiresStepUp: {
          actionIntentId: 'ACT-IDENTITY_UPDATE_STEP_UP-V1',
          actionIntentDigest: session.platformStepUpActionIntentDigest,
          resourceId: session.sessionId,
          resourceDigest: digest({
            purpose: 'rpc-platform-catalogue',
            sessionId: session.sessionId,
          }),
        },
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  }
  const value = query.data.participantId
    ? await ownerJson(response, participant, request)
    : query.data.kind !== 'participants'
      ? await ownerJson(response, proposalPage, request)
      : await ownerJson(response, page, request);
  if (isResponse(value)) return value;
  const fresh = await authenticated(request, runtime);
  if (
    !fresh ||
    fresh.sessionId !== current.sessionId ||
    fresh.contextEpoch !== current.contextEpoch
  )
    return safeProblem('PC-AUTH-0005', request);
  if ('items' in value)
    return NextResponse.json(
      {
        ...value,
        nextCursor: value.nextCursor
          ? sealBffPayload({ binding, after: value.nextCursor }, runtime.cookieKey, cursorPurpose)
          : null,
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  return NextResponse.json({ item: value }, { headers: { 'Cache-Control': 'no-store' } });
}
