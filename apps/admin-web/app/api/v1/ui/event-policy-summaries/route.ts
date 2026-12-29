import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { authenticated, localRuntimeConfig, safeProblem } from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

const resultSchema = z.strictObject({
  items: z
    .array(
      z.strictObject({
        policyVersionId: z.string().startsWith('urn:openpc:policy-version:'),
        policySetId: z.string().startsWith('urn:openpc:policy-set:'),
        semanticVersion: z.string(),
        name: z.string(),
        roleName: z.string().nullable(),
        contractName: z.string().nullable(),
        contractAddress: z.string().nullable(),
      }),
    )
    .max(25),
  omitted: z.number().int().min(0).max(25),
});

export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  const session = runtime && (await authenticated(request, runtime));
  if (!runtime || !session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem('PC-AUTH-0005', request);
  const query = z
    .strictObject({ ids: z.string().min(1).max(1000) })
    .safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (!query.success || request.nextUrl.searchParams.size !== 1)
    return safeProblem('PC-DATA-6004', request);
  const ids = query.data.ids.split(',');
  if (
    ids.length > 25 ||
    new Set(ids).size !== ids.length ||
    ids.some((id) => !z.uuidv7().safeParse(id).success)
  )
    return safeProblem('PC-DATA-6004', request);
  const response = await fetch(
    `${runtime.publicApiUrl}/api/v1/policy-versions/event-summaries?${new URLSearchParams({ ids: ids.join(',') })}`,
    {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(80000)]),
    },
  ).catch(() => undefined);
  const result = await ownerJson(response, resultSchema, request);
  if (isResponse(result)) return result;
  const returned = result.items.map((item) => item.policyVersionId.slice(-36));
  if (
    result.items.length + result.omitted !== ids.length ||
    new Set(returned).size !== returned.length ||
    returned.some((id) => !ids.includes(id))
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
    return safeProblem('PC-AUTH-0005', request);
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
