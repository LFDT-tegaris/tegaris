import { installationStatus } from '../../../../features/explorer-login/installation-status-contract';
import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { explorerInvitePagePath } from '../../../../features/explorer-login/invite-contract';
import {
  explorerWalletAdminAction,
  explorerWalletInvitationReply,
  explorerWalletRequestItems,
  walletRequestPageSize,
} from '../../../../features/explorer-login/wallet-admin-contract';
import { invitationActor } from '../../../../lib/workbench-shared/lib/invitation-workflow';
import { actorBinding } from './local-recovery-model';
import {
  contextAdmitted,
  csrf,
  digest,
  isResponse,
  ownerJson,
  publicHeaders,
} from './local-governance-api';
import {
  authenticated,
  explorerWalletRequestCursorPurpose,
  localRuntimeConfig,
  openBffPayload,
  safeProblem,
  sameOrigin,
  sealBffPayload,
} from './local-runtime';

const noStore = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
const requestCursor = z.strictObject({
  actor: invitationActor,
  after: z.uuidv7(),
  limit: z.number().int(),
});
const queryShape = z.strictObject({
  limit: z.coerce.number().int().min(1).max(walletRequestPageSize).default(walletRequestPageSize),
  cursor: z.string().min(1).max(2_048).optional(),
});
const walletIntent = 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1';

async function workbench(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return undefined;
  const session = await authenticated(request, runtime);
  const actor = session && actorBinding(session);
  if (!session || !actor || !contextAdmitted(session)) return undefined;
  return {
    runtime,
    session,
    actor,
    async stillCurrent() {
      const current = await authenticated(request, runtime);
      const binding = current && actorBinding(current);
      return !!binding && digest(binding) === digest(actor);
    },
  };
}

export async function readExplorerWalletRequests(request: NextRequest) {
  const context = await workbench(request);
  if (!context) return safeProblem('PC-AUTH-0005', request);
  const fields = [...request.nextUrl.searchParams];
  const input = queryShape.safeParse(Object.fromEntries(fields));
  if (!input.success || new Set(fields.map(([name]) => name)).size !== fields.length) {
    return safeProblem('PC-DATA-6004', request);
  }
  const { runtime, session, actor } = context;
  const parameters = new URLSearchParams({
    privacyDomainId: session.privacyDomainId!,
    limit: String(input.data.limit),
  });
  if (input.data.cursor) {
    const cursor = requestCursor.safeParse(
      openBffPayload(input.data.cursor, runtime.cookieKey, explorerWalletRequestCursorPurpose),
    );
    if (
      !cursor.success ||
      digest(cursor.data.actor) !== digest(actor) ||
      cursor.data.limit !== input.data.limit
    ) {
      return safeProblem('PC-DATA-6004', request);
    }
    parameters.set('before', cursor.data.after);
  }
  const result = await ownerJson(
    await fetch(`${runtime.publicApiUrl}/v1/identity/explorer-wallet-requests?${parameters}`, {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: request.signal,
    }).catch(() => undefined),
    z.strictObject({ items: explorerWalletRequestItems, next_request_id: z.uuidv7().nullable() }),
    request,
  );
  if (isResponse(result)) return result;
  if (
    result.items.length > input.data.limit ||
    result.items.some((row, index) => {
      const predecessor = result.items[index - 1]?.request_id ?? parameters.get('before');
      return predecessor !== null && row.request_id >= predecessor;
    }) ||
    (result.next_request_id !== null &&
      (result.items.length !== input.data.limit ||
        result.next_request_id !== result.items.at(-1)?.request_id))
  ) {
    return safeProblem('PC-INTEGRATION-5001', request);
  }
  if (!(await context.stillCurrent())) return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(
    {
      items: result.items,
      next_cursor: result.next_request_id
        ? sealBffPayload(
            { actor, after: result.next_request_id, limit: input.data.limit },
            runtime.cookieKey,
            explorerWalletRequestCursorPurpose,
          )
        : null,
    },
    { headers: noStore },
  );
}

export async function readExplorerInstallationStatus(request: NextRequest) {
  const context = await workbench(request);
  if (!context || request.nextUrl.search) return safeProblem('PC-AUTH-0005', request);
  const { runtime, session } = context;
  const parameters = new URLSearchParams({ privacyDomainId: session.privacyDomainId! });
  const result = await ownerJson(
    await fetch(`${runtime.publicApiUrl}/v1/identity/explorer-installation-status?${parameters}`, {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: request.signal,
    }).catch(() => undefined),
    installationStatus,
    request,
  );
  if (isResponse(result)) return result;
  if (
    (result.participant_id && result.participant_id !== session.participantId) ||
    (result.privacy_domain_id && result.privacy_domain_id !== session.privacyDomainId) ||
    !(await context.stillCurrent())
  )
    return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(result, { headers: noStore });
}

export async function mutateExplorerWallet(
  request: NextRequest,
  action: (typeof explorerWalletAdminAction)[keyof typeof explorerWalletAdminAction],
  id?: string,
) {
  if (!sameOrigin(request) || request.nextUrl.search) return safeProblem('PC-AUTH-0005', request);
  const context = await workbench(request);
  if (!context) return safeProblem('PC-AUTH-0005', request);
  const input: unknown = await request.json().catch(() => undefined);
  const issue = action === explorerWalletAdminAction.Issue;
  const parsed = issue
    ? z.strictObject({ binding_id: z.uuidv7() }).safeParse(input)
    : z.strictObject({}).safeParse(input);
  if (!parsed.success || (!issue && !z.uuidv7().safeParse(id).success)) {
    return safeProblem('PC-DATA-6004', request);
  }
  const { runtime, session } = context;
  const proof = await csrf(runtime, session, walletIntent, request.signal);
  if (!proof) return safeProblem('PC-AUTH-0005', request);
  const path = issue
    ? '/v1/identity/explorer-wallet-invitations'
    : action === explorerWalletAdminAction.Cancel
      ? `/v1/identity/explorer-wallet-invitations/${id}/cancel`
      : `/v1/identity/explorer-wallet-requests/${id}/dismiss`;
  const upstream = await fetch(`${runtime.publicApiUrl}${path}`, {
    method: 'POST',
    cache: 'no-store',
    signal: AbortSignal.timeout(5000),
    headers: {
      ...publicHeaders(runtime, session),
      'Content-Type': 'application/json',
      'X-CSRF-Token': proof,
    },
    body: JSON.stringify(parsed.data),
  }).catch(() => undefined);
  if (upstream?.status === 204 && !issue) {
    return (await context.stillCurrent())
      ? new NextResponse(null, { status: 204, headers: noStore })
      : safeProblem('PC-AUTH-0005', request);
  }
  if (upstream?.status === 409 || upstream?.status === 404) {
    return new NextResponse(null, { status: upstream.status, headers: noStore });
  }
  const result = await ownerJson(upstream, explorerWalletInvitationReply, request);
  if (isResponse(result)) return result;
  const url = new URL(result.invitation_url);
  if (
    !issue ||
    upstream?.status !== 201 ||
    url.protocol !== 'https:' ||
    url.pathname !== explorerInvitePagePath ||
    url.search ||
    url.username ||
    url.password ||
    !/^[A-Za-z0-9_-]{43}$/u.test(url.hash.slice(1))
  )
    return safeProblem('PC-INTEGRATION-5001', request);
  if (!(await context.stillCurrent())) return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(result, { status: 201, headers: noStore });
}
