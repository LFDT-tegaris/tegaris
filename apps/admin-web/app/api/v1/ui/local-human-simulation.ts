import { NextResponse, type NextRequest } from 'next/server';
import {
  humanSimulationPage,
  humanSimulationQuery,
} from '../../../../../../services/module-registry/src/human-simulation-contract';
import { actorBinding } from './local-recovery-model';
import { digest, isResponse, ownerJson, publicHeaders } from './local-governance-api';
import { authenticated, localRuntimeConfig, safeProblem } from './local-runtime';

export async function readHumanSimulationAuthorities(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-AUTH-0005', request);
  const session = await authenticated(request, runtime);
  const actor = session && actorBinding(session);
  if (!session || !actor) return safeProblem('PC-AUTH-0005', request);
  const keys = [...request.nextUrl.searchParams.keys()];
  const query = humanSimulationQuery.safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!query.success || new Set(keys).size !== keys.length)
    return safeProblem('PC-DATA-6004', request);
  const parameters = new URLSearchParams({
    method: query.data.method,
    search: query.data.search,
    limit: String(query.data.limit),
    ...(query.data.cursor ? { cursor: query.data.cursor } : {}),
  });
  const result = await ownerJson(
    await fetch(
      `${runtime.publicApiUrl}/api/v1/policy-human-simulation-authorities?${parameters}`,
      {
        cache: 'no-store',
        headers: publicHeaders(runtime, session),
      },
    ).catch(() => undefined),
    humanSimulationPage,
    request,
  );
  if (isResponse(result)) return result;
  const fresh = await authenticated(request, runtime);
  const current = fresh && actorBinding(fresh);
  if (
    !fresh ||
    !current ||
    digest(current) !== digest(actor) ||
    fresh.sessionToken !== session.sessionToken
  )
    return safeProblem('PC-AUTH-0005', request);
  if (
    result.authorizedEmpty !== (result.items.length === 0) ||
    result.items.length > query.data.limit ||
    (result.nextCursor !== null && result.items.length !== query.data.limit)
  )
    return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json({ actor, ...result }, { headers: { 'Cache-Control': 'no-store' } });
}
