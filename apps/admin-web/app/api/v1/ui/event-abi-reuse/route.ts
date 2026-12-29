import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import {
  abiArtifactResponseSchema,
  canonicalAbiBytes,
} from '../../../../../../../services/control-api/src/configuration/contract-assets';
import { MAX_ABI_ITEMS } from '../../../../../../../services/control-api/src/configuration/contract-abi/limits';
import { MAX_ABI_SOURCE_BYTES } from '../../../../../../../services/control-api/src/configuration/contract-abi/provenance';
import { sha256 } from '../../../../../../../services/control-api/src/configuration/digest';
import { collectionResponseSchema } from '../../../../../../../services/control-api/src/configuration/resource-contracts';
import { abiReuseChoiceSchema } from '../../../../../lib/workbench-shared/lib/event-contract-onboarding';
import { eventActorKey } from '../../../../../lib/workbench-shared/lib/event-contracts';
import { authenticated, localRuntimeConfig, localOwnerFetch, safeProblem } from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

export const dynamic = 'force-dynamic';
const bodySchema = z.strictObject({
  abiSource: z.string().min(1).max(MAX_ABI_SOURCE_BYTES),
  cursor: z.string().min(1).max(2048).optional(),
});
/** POST carries source text for a read-only exact-digest owner lookup. */
export async function POST(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem(uiProblemCodes.unavailable, request);
  const session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  const body = bodySchema.safeParse(await request.json().catch(() => undefined));
  if (!body.success || Buffer.byteLength(body.data.abiSource, 'utf8') > MAX_ABI_SOURCE_BYTES)
    return safeProblem(uiProblemCodes.invalidRequest, request);
  const abi = abiArtifactResponseSchema.shape.canonicalAbi
    .min(1)
    .max(MAX_ABI_ITEMS)
    .safeParse(
      (() => {
        try {
          return JSON.parse(body.data.abiSource);
        } catch {
          return undefined;
        }
      })(),
    );
  if (!abi.success) return safeProblem(uiProblemCodes.invalidRequest, request);
  const abiDigest = sha256(canonicalAbiBytes(abi.data));
  const actor = {
    sessionId: session.sessionId,
    principalId: session.principalId,
    participantId: session.participantId,
    privacyDomainId: session.privacyDomainId,
    contextEpoch: session.contextEpoch,
  };
  const query = new URLSearchParams({
    limit: '25',
    sort: '-updatedAt',
    filter: `abiDigest:eq:${abiDigest}`,
    ...(body.data.cursor ? { cursor: body.data.cursor } : {}),
  });
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/abi-artifacts/summaries?${query}`,
    {
      method: 'GET',
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(15_000)]),
    },
  ).catch(() => undefined);
  const page = await ownerJson(
    response,
    collectionResponseSchema(abiArtifactResponseSchema.omit({ canonicalAbi: true })),
    request,
  );
  if (isResponse(page)) return page;
  if (page.items.some((item) => item.abiDigest !== abiDigest))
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
      abiDigest,
      ...page,
      items: page.items.map((item) => abiReuseChoiceSchema.parse(item)),
    },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
