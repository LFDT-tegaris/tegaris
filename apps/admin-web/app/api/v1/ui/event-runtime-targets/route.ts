import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import {
  runtimeTargetResponseSchema,
  collectionResponseSchema,
} from '../../../../../../../services/control-api/src/configuration/resource-contracts';
import { eventActorKey } from '../../../../../lib/workbench-shared/lib/event-contracts';
import { authenticated, localRuntimeConfig, localOwnerFetch, safeProblem } from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

const querySchema = z.strictObject({ cursor: z.string().min(1).max(2048).optional() });
export const dynamic = 'force-dynamic';
export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem(uiProblemCodes.unavailable, request);
  const session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  const query = querySchema.safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!query.success || request.nextUrl.searchParams.size !== Object.keys(query.data).length)
    return safeProblem(uiProblemCodes.invalidRequest, request);
  const actor = {
    sessionId: session.sessionId,
    principalId: session.principalId,
    participantId: session.participantId,
    privacyDomainId: session.privacyDomainId,
    contextEpoch: session.contextEpoch,
  };
  const pageQuery = new URLSearchParams({
    limit: '25',
    sort: '-updatedAt',
    ...(query.data.cursor ? { cursor: query.data.cursor } : {}),
  });
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/runtime-targets?${pageQuery}`,
    {
      method: 'GET',
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: request.signal,
    },
  ).catch(() => undefined);
  const page = await ownerJson(
    response,
    collectionResponseSchema(runtimeTargetResponseSchema),
    request,
  );
  if (isResponse(page)) return page;
  if (
    page.items.some(
      (target) => target.participantId !== `urn:openpc:participant:${actor.participantId}`,
    )
  )
    return safeProblem(uiProblemCodes.unavailable, request);
  const current = await authenticated(request, runtime);
  if (
    !current ||
    current.contextMode !== 'PARTICIPANT' ||
    !current.privacyDomainId ||
    eventActorKey({ ...current, privacyDomainId: current.privacyDomainId }) !== eventActorKey(actor)
  )
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  return NextResponse.json(
    {
      actor,
      ...page,
      items: page.items.map((target) => ({ targetId: target.targetId, state: target.state })),
    },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
