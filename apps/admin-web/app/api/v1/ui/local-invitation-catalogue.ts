import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import {
  invitationCatalogueQuery,
  invitationSummary,
  invitationListItem,
} from '../../../../lib/workbench-shared/lib/invitation-catalogue';
import { invitationActor } from '../../../../lib/workbench-shared/lib/invitation-workflow';
import { actorBinding } from './local-recovery-model';
import { digest, isResponse, ownerJson, publicHeaders } from './local-governance-api';
import {
  authenticated,
  localRuntimeConfig,
  openBffPayload,
  safeProblem,
  sealBffPayload,
} from './local-runtime';

const cursorPurpose = 'invitation-catalogue-cursor';
const cursorSchema = z.strictObject({
  actor: invitationActor,
  search: z.string(),
  state: z.string(),
  after: z.uuid(),
  limit: z.number().int().min(1).max(50),
  view: z.literal('summary').optional(),
});

export async function readInvitationCatalogue(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-AUTH-0005', request);
  const session = await authenticated(request, runtime);
  const actor = session && actorBinding(session);
  if (!session || !actor) return safeProblem('PC-AUTH-0005', request);
  if (
    new Set(request.nextUrl.searchParams.keys()).size !==
    [...request.nextUrl.searchParams.keys()].length
  )
    return safeProblem('PC-DATA-6004', request);
  const query = invitationCatalogueQuery.safeParse(
    Object.fromEntries(request.nextUrl.searchParams),
  );
  if (!query.success) return safeProblem('PC-DATA-6004', request);
  const pageSize = query.data.limit;
  let after: string | undefined;
  if (query.data.cursor) {
    const parsed = cursorSchema.safeParse(
      openBffPayload(query.data.cursor, runtime.cookieKey, cursorPurpose),
    );
    if (
      !parsed.success ||
      digest(parsed.data.actor) !== digest(actor) ||
      parsed.data.search !== query.data.search ||
      parsed.data.state !== query.data.state ||
      parsed.data.limit !== query.data.limit ||
      parsed.data.view !== query.data.view
    )
      return safeProblem('PC-DATA-6004', request);
    after = parsed.data.after;
  }
  const parameters = new URLSearchParams({
    search: query.data.search,
    state: query.data.state,
    limit: String(pageSize),
    ...(query.data.view ? { view: query.data.view } : {}),
    ...(after ? { after } : {}),
  });
  const result = await ownerJson(
    await fetch(`${runtime.publicApiUrl}/v1/identity/invitations?${parameters}`, {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
    }).catch(() => undefined),
    z.strictObject({
      items: z
        .array(query.data.view === 'summary' ? invitationListItem : invitationSummary)
        .max(pageSize),
      nextCursor: z.uuid().nullable(),
    }),
    request,
  );
  if (isResponse(result)) return result;
  if (
    result.items.some(
      (item, index) => item.invitationId <= (result.items[index - 1]?.invitationId ?? after ?? ''),
    ) ||
    (result.nextCursor !== null &&
      (result.items.length !== pageSize || result.nextCursor !== result.items.at(-1)?.invitationId))
  )
    return safeProblem('PC-INTEGRATION-5001', request);
  const current = await authenticated(request, runtime);
  const currentActor = current && actorBinding(current);
  if (!currentActor || digest(currentActor) !== digest(actor))
    return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(
    {
      actor,
      items: result.items,
      nextCursor: result.nextCursor
        ? sealBffPayload(
            {
              actor,
              search: query.data.search,
              state: query.data.state,
              limit: pageSize,
              ...(query.data.view ? { view: query.data.view } : {}),
              after: result.nextCursor,
            },
            runtime.cookieKey,
            cursorPurpose,
          )
        : null,
    },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
