import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import { authenticated, localRuntimeConfig, safeProblem } from '../local-runtime';
import { policyVersionSummaryPageSchema } from '../../../../../../../services/module-registry/src/policy-version-read-contract';
import { ownerJson, isResponse, publicHeaders } from '../local-governance-api';

const reference = (kind: string) =>
  z.string().regex(new RegExp(`^urn:openpc:${kind}:[0-9a-f-]{36}$`, 'u'));
export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  const session = runtime && (await authenticated(request, runtime));
  if (!runtime || !session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem('PC-AUTH-0005', request);
  const query = z
    .strictObject({
      policySetId: reference('policy-set').optional(),
      cursor: z.string().min(1).max(2048).optional(),
    })
    .safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!query.success || request.nextUrl.searchParams.size !== Object.keys(query.data).length)
    return safeProblem('PC-DATA-6004', request);
  const parameters = new URLSearchParams({
    limit: '25',
    view: 'summary',
    ...(query.data.policySetId ? { filter: `policySetId:eq:${query.data.policySetId}` } : {}),
    ...(query.data.cursor ? { cursor: query.data.cursor } : {}),
  });
  const result = await ownerJson(
    await fetch(`${runtime.publicApiUrl}/api/v1/policy-versions?${parameters}`, {
      headers: publicHeaders(runtime, session),
      cache: 'no-store',
      signal: AbortSignal.timeout(15000),
    }).catch(() => undefined),
    policyVersionSummaryPageSchema,
    request,
  );
  if (isResponse(result)) return result;
  if (
    query.data.policySetId &&
    result.items.some((item) => item.policySetId !== query.data.policySetId)
  )
    return safeProblem('PC-INTEGRATION-5001', request);
  const current = await authenticated(request, runtime);
  if (
    !current ||
    current.contextMode !== 'PARTICIPANT' ||
    ['sessionId', 'principalId', 'participantId', 'privacyDomainId', 'contextEpoch'].some(
      (field) => current[field as keyof typeof current] !== session[field as keyof typeof session],
    )
  )
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  return NextResponse.json(
    {
      actor: {
        sessionId: session.sessionId,
        principalId: session.principalId,
        participantId: session.participantId,
        privacyDomainId: session.privacyDomainId,
        contextEpoch: session.contextEpoch,
      },
      ...result,
    },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
