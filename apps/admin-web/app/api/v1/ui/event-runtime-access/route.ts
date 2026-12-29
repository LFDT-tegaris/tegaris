import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import { runtimeTargetResponseSchema } from '../../../../../../../services/control-api/src/configuration/resource-contracts';
import { eventActorKey } from '../../../../../lib/workbench-shared/lib/event-contracts';
import {
  configuredEventRuntimeEndpoint,
  eventRuntimeEndpointSetting,
} from '../../../../../lib/workbench-shared/lib/event-runtime-access';
import { authenticated, localRuntimeConfig, localOwnerFetch, safeProblem } from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

const querySchema = z.strictObject({ targetId: z.uuidv7() });
export const dynamic = 'force-dynamic';
export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem(uiProblemCodes.unavailable, request);
  const session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  const query = querySchema.safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!query.success || request.nextUrl.searchParams.size !== 1)
    return safeProblem(uiProblemCodes.invalidRequest, request);
  const actor = {
    sessionId: session.sessionId,
    principalId: session.principalId,
    participantId: session.participantId,
    privacyDomainId: session.privacyDomainId,
    contextEpoch: session.contextEpoch,
  };
  const targetRef = `urn:openpc:resource:${query.data.targetId}`;
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/runtime-targets/${encodeURIComponent(targetRef)}`,
    {
      method: 'GET',
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: request.signal,
    },
  ).catch(() => undefined);
  const target = await ownerJson(response, runtimeTargetResponseSchema, request);
  if (isResponse(target)) return target;
  if (
    target.targetId !== targetRef ||
    target.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    return safeProblem(uiProblemCodes.unavailable, request);
  let endpoint: string | null;
  try {
    endpoint = configuredEventRuntimeEndpoint(process.env[eventRuntimeEndpointSetting], targetRef);
  } catch {
    return safeProblem(uiProblemCodes.unavailable, request);
  }
  const current = await authenticated(request, runtime);
  if (
    !current ||
    current.contextMode !== 'PARTICIPANT' ||
    !current.privacyDomainId ||
    eventActorKey({ ...current, privacyDomainId: current.privacyDomainId }) !== eventActorKey(actor)
  )
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  return NextResponse.json(
    { actor, target, endpoint },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
