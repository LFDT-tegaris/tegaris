import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { moduleSummary } from '../../../../lib/workbench-shared/lib/module-catalogue';
import { actorBinding } from './local-recovery-model';
import {
  approvalPageSchema,
  digest,
  isResponse,
  ownerJson,
  publicHeaders,
} from './local-governance-api';
import { authenticated, localRuntimeConfig, safeProblem } from './local-runtime';

export async function readModuleCatalogue(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-AUTH-0005', request);
  const session = await authenticated(request, runtime);
  const actor = session && actorBinding(session);
  if (!session || !actor) return safeProblem('PC-AUTH-0005', request);
  const query = z
    .strictObject({
      moduleId: moduleSummary.shape.moduleId.optional(),
      approvals: z.literal('1').optional(),
      cursor: z.string().max(2048).optional(),
      search: z.string().trim().max(126).default(''),
      limit: z.coerce.number().int().min(1).max(25).default(25),
    })
    .safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (
    !query.success ||
    new Set(request.nextUrl.searchParams.keys()).size !==
      [...request.nextUrl.searchParams.keys()].length ||
    (query.success &&
      query.data.search !== '' &&
      !moduleSummary.shape.moduleId.safeParse(query.data.search).success)
  )
    return safeProblem('PC-DATA-6004', request);
  if (query.data.approvals) {
    const queryString = new URLSearchParams({
      family: 'module',
      limit: String(query.data.limit),
      sort: '-updatedAt',
      ...(query.data.cursor ? { cursor: query.data.cursor } : {}),
    });
    const page = await ownerJson(
      await fetch(`${runtime.publicApiUrl}/api/v1/approval-requests?${queryString}`, {
        cache: 'no-store',
        headers: publicHeaders(runtime, session),
      }).catch(() => undefined),
      approvalPageSchema,
      request,
    );
    if (isResponse(page)) return page;
    const refreshed = await authenticated(request, runtime);
    const current = refreshed && actorBinding(refreshed);
    if (!current || digest(current) !== digest(actor)) return safeProblem('PC-AUTH-0005', request);
    return NextResponse.json(
      { actor, items: page.items, nextCursor: page.nextCursor },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  }
  const parameters = new URLSearchParams({
    limit: String(query.data.limit),
    sort: 'moduleId',
    ...(query.data.cursor ? { cursor: query.data.cursor } : {}),
    ...(query.data.search ? { filter: `moduleId:eq:${query.data.search}` } : {}),
  });
  const path = query.data.moduleId
    ? `modules/${encodeURIComponent(query.data.moduleId)}`
    : `modules?${parameters}`;
  const response = await fetch(`${runtime.publicApiUrl}/api/v1/${path}`, {
    cache: 'no-store',
    headers: publicHeaders(runtime, session),
  }).catch(() => undefined);
  const body = query.data.moduleId
    ? await ownerJson(response, moduleSummary, request)
    : await ownerJson(
        response,
        z.object({ items: z.array(moduleSummary).max(25), nextCursor: z.string().nullable() }),
        request,
      );
  if (isResponse(body)) return body;
  const current = await authenticated(request, runtime);
  const fresh = current && actorBinding(current);
  if (!fresh || digest(fresh) !== digest(actor)) return safeProblem('PC-AUTH-0005', request);
  return NextResponse.json(query.data.moduleId ? { actor, item: body } : { actor, ...body }, {
    headers: { 'Cache-Control': 'no-store' },
  });
}
