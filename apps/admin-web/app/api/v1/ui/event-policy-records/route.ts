import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { uiProblemCodes } from '@openpc/ui-shell';
import { policyVersionCreateOperation } from '../../../../../../../packages/security-kernel/src/policy-lifecycle-operations';
import { operationResponseSchema } from '../../../../../../../services/control-api/src/configuration/resource-contracts';
import {
  eventPolicyReadSchema,
  eventPolicyLifecycleReadSchema,
  eventLifecycleRepresentation,
} from '../../../../../../../services/module-registry/src/event-policy-read-contract';
import { inspectionActorKey } from '../../../../../lib/workbench-shared/lib/contract-method-inspection';
import { authenticated, localRuntimeConfig, localOwnerFetch, safeProblem } from '../local-runtime';
import { isResponse, ownerJson, publicHeaders } from '../local-governance-api';

const querySchema = z.union([
  z.strictObject({ operationId: z.uuidv7() }),
  z.strictObject({ versionId: z.uuidv7() }),
  z.strictObject({
    versionId: z.uuidv7(),
    representation: z.literal(eventLifecycleRepresentation),
  }),
]);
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
  const selection = query.data;
  const path =
    'operationId' in selection
      ? `/api/v1/operations/${selection.operationId}`
      : `/api/v1/policy-versions/${encodeURIComponent(`urn:openpc:policy-version:${selection.versionId}`)}/event-authoring${'representation' in selection ? `?representation=${selection.representation}` : ''}`;
  const response = await localOwnerFetch(`${runtime.publicApiUrl}${path}`, {
    method: 'GET',
    cache: 'no-store',
    headers: publicHeaders(runtime, session),
    signal: request.signal,
  }).catch(() => undefined);
  const result =
    'operationId' in selection
      ? await ownerJson(response, operationResponseSchema, request)
      : 'representation' in selection
        ? await ownerJson(response, eventPolicyLifecycleReadSchema, request)
        : await ownerJson(response, eventPolicyReadSchema, request);
  if (isResponse(result)) return result;
  if (
    'operationId' in selection &&
    (!('operationId' in result) ||
      result.operationId !== selection.operationId ||
      result.actionIntentId !== policyVersionCreateOperation.actionIntentId)
  )
    return safeProblem(uiProblemCodes.unavailable, request);
  if (
    'versionId' in selection &&
    (!('policyVersionId' in result) ||
      result.policyVersionId !== `urn:openpc:policy-version:${selection.versionId}`)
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
  return NextResponse.json({ actor, record: result }, { headers: { 'Cache-Control': 'no-store' } });
}
