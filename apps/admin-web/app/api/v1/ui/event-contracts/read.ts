import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import {
  bindingEventDefinitionsSchema,
  bindingMethodDefinitionsSchema,
} from '../../../../../../../services/control-api/src/configuration/contract-abi/binding-definitions';
import { runtimeBindingCatalogueRecordSchema } from '../../../../../../../services/control-api/src/configuration/contract-abi/binding-record';
import {
  collectionResponseSchema,
  resourceUrnSchema,
} from '../../../../../../../services/control-api/src/configuration/resource-contracts';
import { inspectionActorKey } from '../../../../../lib/workbench-shared/lib/contract-method-inspection';
import {
  authenticated,
  localRuntimeConfig,
  localOwnerFetch,
  responseIds,
  safeProblem,
} from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

const eventContractPageSize = 10;

const querySchema = z.union([
  z.strictObject({
    bindingId: resourceUrnSchema,
    kind: z.enum(['methods', 'events']).optional(),
    include: z.literal('abi').optional(),
  }),
  z.strictObject({
    address: z.string().regex(/^0x[0-9a-fA-F]{0,40}$/u),
    chainId: z
      .string()
      .regex(/^[1-9][0-9]{0,19}$/u)
      .optional(),
    cursor: z.string().min(1).max(2048).optional(),
  }),
  z.strictObject({
    search: z
      .string()
      .trim()
      .min(1)
      .max(160)
      .regex(/^[^\r\n]+$/u),
    cursor: z.string().min(1).max(2048).optional(),
  }),
]);

/** Owner-authorized discovery only. Browser selections supply no read authority. */
export async function readEventContracts(request: NextRequest) {
  const ids = responseIds(request);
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
  const selection = query.data;
  const path =
    'bindingId' in selection
      ? `/api/v1/contract-runtime-bindings/${encodeURIComponent(selection.bindingId)}/${selection.kind ?? 'events'}${selection.include ? '?include=abi' : ''}`
      : `/api/v1/contract-runtime-bindings/summaries?${new URLSearchParams({
          limit: String(eventContractPageSize),
          sort: '-updatedAt',
          filter:
            'search' in selection
              ? `displayName:contains:${selection.search.toLowerCase()}`
              : `contractAddress:prefix:${selection.address.toLowerCase()}`,
          ...('chainId' in selection && selection.chainId ? { chainId: selection.chainId } : {}),
          ...(selection.cursor ? { cursor: selection.cursor } : {}),
        })}`;
  const response = await localOwnerFetch(`${runtime.publicApiUrl}${path}`, {
    method: 'GET',
    headers: publicHeaders(runtime, session, ids),
    cache: 'no-store',
    signal: AbortSignal.any([request.signal, AbortSignal.timeout(15_000)]),
  }).catch(() => undefined);
  const result =
    'bindingId' in selection
      ? selection.kind === 'methods'
        ? await ownerJson(response, bindingMethodDefinitionsSchema, request)
        : await ownerJson(response, bindingEventDefinitionsSchema, request)
      : await ownerJson(
          response,
          collectionResponseSchema(
            runtimeBindingCatalogueRecordSchema.omit({ transactionPolicy: true }),
          ),
          request,
        );
  if (isResponse(result)) return result;
  if (
    'bindingId' in selection &&
    (!('runtimeBindingId' in result) || result.runtimeBindingId !== selection.bindingId)
  )
    return safeProblem(uiProblemCodes.unavailable, request);
  if (
    !('bindingId' in selection) &&
    'items' in result &&
    result.items.some((item) =>
      'search' in selection
        ? !item.displayName.toLowerCase().includes(selection.search.toLowerCase())
        : !item.contractAddress.toLowerCase().startsWith(selection.address.toLowerCase()) ||
          (selection.chainId !== undefined && item.chainId !== selection.chainId),
    )
  )
    return safeProblem(uiProblemCodes.unavailable, request);
  const current = await authenticated(request, runtime);
  if (
    !current ||
    current.contextMode !== 'PARTICIPANT' ||
    !current.privacyDomainId ||
    inspectionActorKey({ ...current, privacyDomainId: current.privacyDomainId }) !==
      inspectionActorKey(actor)
  )
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  return NextResponse.json(
    { actor, ...result },
    {
      headers: {
        'Cache-Control': 'no-store',
        'X-Request-ID': ids.requestId,
        'X-Correlation-ID': ids.correlationId,
      },
    },
  );
}
