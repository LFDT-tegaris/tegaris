import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import { eventAuthoringBasePageSchema } from '../../../../../../../services/module-registry/src/event-authoring-context-contract';
import { inspectionActorKey } from '../../../../../lib/workbench-shared/lib/contract-method-inspection';
import { authenticated, localRuntimeConfig, localOwnerFetch, safeProblem } from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

export const dynamic = 'force-dynamic';
export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem(uiProblemCodes.unavailable, request);
  const session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  const query = z
    .strictObject({ cursor: z.string().min(1).max(2048).optional() })
    .safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!query.success || request.nextUrl.searchParams.size !== Object.keys(query.data).length)
    return safeProblem(uiProblemCodes.invalidRequest, request);
  const actor = {
    sessionId: session.sessionId,
    principalId: session.principalId,
    participantId: session.participantId,
    privacyDomainId: session.privacyDomainId,
    contextEpoch: session.contextEpoch,
  };
  const parameters = new URLSearchParams({
    limit: '25',
    ...(query.data.cursor ? { cursor: query.data.cursor } : {}),
  });
  const result = await ownerJson(
    await localOwnerFetch(
      `${runtime.publicApiUrl}/api/v1/policy-versions/event-authoring-bases?${parameters}`,
      {
        method: 'GET',
        cache: 'no-store',
        headers: publicHeaders(runtime, session),
        signal: request.signal,
      },
    ).catch(() => undefined),
    eventAuthoringBasePageSchema,
    request,
  );
  if (isResponse(result)) return result;
  const current = await authenticated(request, runtime);
  if (
    !current ||
    current.contextMode !== 'PARTICIPANT' ||
    !current.privacyDomainId ||
    inspectionActorKey({ ...current, privacyDomainId: current.privacyDomainId }) !==
      inspectionActorKey(actor)
  )
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  return NextResponse.json({ actor, ...result }, { headers: { 'Cache-Control': 'no-store' } });
}
