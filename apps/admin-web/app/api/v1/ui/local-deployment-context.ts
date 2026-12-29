import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { deploymentContextResponseSchema } from '../../../../../../services/control-api/src/configuration/deployment/context-contract';
import { authenticated, localRuntimeConfig, safeProblem } from './local-runtime';
import { isResponse, ownerJson, publicHeaders } from './local-governance-api';

export async function readDeploymentContext(request: NextRequest) {
  const entries = [...request.nextUrl.searchParams.entries()];
  const input = z.strictObject({ targetId: z.uuidv7() }).safeParse(Object.fromEntries(entries));
  if (!input.success || entries.length !== 1) return safeProblem('PC-DATA-6004', request);
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-INTEGRATION-5001', request);
  const session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem('PC-AUTH-0005', request);
  const result = await ownerJson(
    await fetch(
      `${runtime.publicApiUrl}/api/v1/runtime-targets/${input.data.targetId}/deployment-context`,
      {
        headers: publicHeaders(runtime, session),
        cache: 'no-store',
        signal: AbortSignal.timeout(15000),
      },
    ).catch(() => undefined),
    deploymentContextResponseSchema,
    request,
  );
  if (isResponse(result)) return result;
  if (result.targetRef !== `urn:openpc:resource:${input.data.targetId}`)
    return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json(
    {
      actor: {
        sessionId: session.sessionId,
        principalId: session.principalId,
        participantId: session.participantId,
        privacyDomainId: session.privacyDomainId,
        contextEpoch: session.contextEpoch,
      },
      result,
    },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
