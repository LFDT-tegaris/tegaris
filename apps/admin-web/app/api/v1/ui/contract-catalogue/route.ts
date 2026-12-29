import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import { configurationMutationOperation } from '../../../../../../../packages/security-kernel/src/configuration-operations';
import {
  abiArtifactResponseSchema,
  logicalContractResponseSchema,
  runtimeBindingResponseSchema,
  contractMethodPolicyResponseSchema,
  contractMethodSummaryResponseSchema,
  contractMethodSimulationSummaryResponseSchema,
} from '../../../../../../../services/control-api/src/configuration/contract-assets';
import { runtimeBindingCatalogueRecordSchema } from '../../../../../../../services/control-api/src/configuration/contract-abi/binding-record';
import {
  resourceUrnSchema,
  collectionResponseSchema,
} from '../../../../../../../services/control-api/src/configuration/resource-contracts';
import {
  contractCatalogueItem,
  contractCatalogueListItem,
  contractCategorySchema,
  methodSummaryView,
} from '../../../../../lib/workbench-shared/lib/contract-catalogue';
import { eventActorKey } from '../../../../../lib/workbench-shared/lib/event-contracts';
import {
  authenticated,
  localRuntimeConfig,
  localOwnerFetch,
  responseIds,
  safeProblem,
} from '../local-runtime';
import { approvalPageSchema, isResponse, ownerJson, publicHeaders } from '../local-governance-api';

export const dynamic = 'force-dynamic';
const sources = {
  assets: {
    path: 'logical-contract-assets',
    schema: logicalContractResponseSchema,
    filters: ['displayName', 'logicalName'],
    operation: 'CFG-OP-CREATE-LOGICAL-CONTRACT',
  },
  abis: {
    path: 'abi-artifacts',
    schema: abiArtifactResponseSchema,
    filters: ['abiDigest'],
    operation: 'CFG-OP-CREATE-ABI-ARTIFACT',
  },
  bindings: {
    path: 'contract-runtime-bindings',
    schema: runtimeBindingCatalogueRecordSchema,
    filters: ['contractAddress', 'logicalContractId', 'abiArtifactId', 'state'],
    operation: 'CFG-OP-CREATE-RUNTIME-BINDING',
  },
  methods: {
    path: 'contract-method-policies',
    schema: contractMethodPolicyResponseSchema,
    filters: ['runtimeBindingId', 'canonicalSignature', 'state'],
    operation: 'CFG-OP-CREATE-METHOD-POLICY',
  },
} as const;
const querySchema = z.strictObject({
  category: contractCategorySchema,
  id: resourceUrnSchema.optional(),
  requests: z.literal('true').optional(),
  view: z.enum(['summary', 'simulation']).optional(),
  cursor: z.string().min(1).max(2048).optional(),
  field: z.string().max(32).optional(),
  value: z.string().min(1).max(256).optional(),
  limit: z.coerce.number().int().min(1).max(25).default(10),
});
/** Owner reads only. Category/ID selections provide no authority; never use browser cache as inventory. */
export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem(uiProblemCodes.unavailable, request);
  const ids = responseIds(request);
  const session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  const query = querySchema.safeParse(Object.fromEntries(request.nextUrl.searchParams));
  if (
    !query.success ||
    new Set(request.nextUrl.searchParams.keys()).size !== request.nextUrl.searchParams.size
  )
    return safeProblem(uiProblemCodes.invalidRequest, request);
  const { category, id, cursor, field, value, requests, limit, view } = query.data;
  if (category === 'abis' && !requests)
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  if (
    !!field !== !!value ||
    (field && !(sources[category].filters as readonly string[]).includes(field)) ||
    (id && (cursor || field || requests)) ||
    (view && (!['abis', 'bindings', 'methods'].includes(category) || id || requests)) ||
    (view === 'simulation' && category !== 'methods') ||
    (requests && field)
  )
    return safeProblem(uiProblemCodes.invalidRequest, request);
  const actor = {
    sessionId: session.sessionId,
    principalId: session.principalId,
    participantId: session.participantId,
    privacyDomainId: session.privacyDomainId,
    contextEpoch: session.contextEpoch,
  };
  const parameters = new URLSearchParams({
    limit: String(limit),
    sort: '-updatedAt',
    ...(cursor ? { cursor } : {}),
  });
  if (field && value) {
    const exact = field.endsWith('Id') || field === 'abiDigest' || field === 'state';
    const normalized = field.endsWith('Id') ? resourceUrnSchema.safeParse(value) : undefined;
    if (normalized && !normalized.success)
      return safeProblem(uiProblemCodes.invalidRequest, request);
    parameters.set(
      'filter',
      `${field}:${exact ? 'eq' : 'prefix'}:${normalized?.success ? normalized.data.slice(-36) : value}`,
    );
  }
  const operation = configurationMutationOperation(sources[category].operation);
  if (requests) parameters.set('filter', `actionIntentId:eq:${operation.actionIntentId}`);
  const path = requests
    ? `approval-requests?${parameters}`
    : id
      ? `${sources[category].path}/${encodeURIComponent(id)}`
      : `${sources[category].path}${view === 'simulation' ? '/simulation-summaries' : view === 'summary' ? '/summaries' : ''}?${parameters}`;
  const response = await localOwnerFetch(`${runtime.publicApiUrl}/api/v1/${path}`, {
    method: 'GET',
    cache: 'no-store',
    headers: publicHeaders(runtime, session, ids),
    signal: AbortSignal.any([request.signal, AbortSignal.timeout(30_000)]),
  }).catch(() => undefined);
  const schema: z.ZodType =
    id && category === 'bindings'
      ? runtimeBindingResponseSchema
      : view === 'summary' && category === 'abis'
        ? abiArtifactResponseSchema.omit({ canonicalAbi: true })
        : view === 'summary' && category === 'bindings'
          ? runtimeBindingCatalogueRecordSchema.omit({ transactionPolicy: true })
          : view === 'simulation' && category === 'methods'
            ? contractMethodSimulationSummaryResponseSchema
            : view === 'summary' && category === 'methods'
              ? contractMethodSummaryResponseSchema
              : sources[category].schema;
  const owner = await ownerJson(
    response,
    (requests
      ? approvalPageSchema
      : id
        ? schema
        : collectionResponseSchema(schema)) as z.ZodType<unknown>,
    request,
  );
  if (isResponse(owner)) return owner;
  let result: unknown;
  if (requests) {
    const page = approvalPageSchema.parse(owner);
    if (page.items.some((item) => item.actionIntentId !== operation.actionIntentId))
      return safeProblem(uiProblemCodes.unavailable, request);
    result = { actor, ...page };
  } else if (id) {
    const item = contractCatalogueItem.parse({ category, record: owner });
    const expected = {
      assets: 'logicalContractId',
      abis: 'abiArtifactId',
      bindings: 'runtimeBindingId',
      methods: 'contractMethodPolicyId',
    }[category];
    if (!(expected in item.record) || (item.record as Record<string, unknown>)[expected] !== id)
      return safeProblem(uiProblemCodes.unavailable, request);
    result = { actor, item };
  } else {
    const page = collectionResponseSchema(schema).parse(owner);
    result = {
      actor,
      ...page,
      items: page.items.map((record) =>
        view === 'simulation' && category === 'methods'
          ? { category, record: contractMethodSimulationSummaryResponseSchema.parse(record) }
          : view === 'summary' && category === 'methods'
            ? { category, record: methodSummaryView.parse(record) }
            : view === 'summary'
              ? contractCatalogueListItem.parse({ category, record })
              : contractCatalogueItem.parse({ category, record }),
      ),
    };
  }
  const current = await authenticated(request, runtime);
  if (
    !current ||
    current.contextMode !== 'PARTICIPANT' ||
    !current.privacyDomainId ||
    eventActorKey({ ...current, privacyDomainId: current.privacyDomainId }) !== eventActorKey(actor)
  )
    return safeProblem(uiProblemCodes.hiddenOrNotFound, request);
  return NextResponse.json(result, {
    headers: {
      'Cache-Control': 'no-store',
      'X-Request-ID': ids.requestId,
      'X-Correlation-ID': ids.correlationId,
    },
  });
}
