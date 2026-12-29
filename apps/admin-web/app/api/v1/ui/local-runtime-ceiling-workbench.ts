import type { NextRequest } from 'next/server';
import { z } from 'zod';
import {
  runtimeCeilingAllocation,
  runtimeCeilingSourceSchema,
  runtimeCeilingViewSchema,
} from '../../../../../../services/control-api/src/configuration/runtime-ceiling/contract';
import { ownerJson, publicHeaders, isResponse } from './local-governance-api';
import { safeProblem, responseIds, type IdentitySession, type LocalConfig } from './local-runtime';

const scope = z.strictObject({
  platformContextId: z.uuidv7(),
  targetParticipantId: z.uuidv7(),
  targetPrivacyDomainId: z.uuidv7(),
});
const selection = scope.extend({
  resourceIds: z.array(z.string()).min(1).max(256),
  factPublicationTargetResourceIds: z.array(z.string()).min(1).max(256).optional(),
  capabilityIds: z.array(z.string()).min(1).max(7),
  riskClasses: z.array(z.string()).min(1).max(4),
  validUntil: z.iso.datetime({ precision: 3 }),
});

const additionSelection = scope.extend({
  allocations: z.array(runtimeCeilingAllocation).max(256),
  factPublicationTargetResourceIds: selection.shape.factPublicationTargetResourceIds,
  grant: z
    .strictObject({
      capabilityIds: z.array(z.string()).max(7),
      riskClasses: selection.shape.riskClasses,
    })
    .optional(),
});

/** Current epoch/digest are read from the owner, never editable form fields. */
export async function prepareRuntimeCeilingReview(
  request: NextRequest,
  runtime: LocalConfig,
  session: IdentitySession,
  fields: Record<string, unknown>,
  reservationId?: string,
) {
  const addition = additionSelection.safeParse(fields);
  const selected = addition.success ? addition.data : selection.parse(fields);
  const response = await fetch(
    `${runtime.publicApiUrl}/api/v1/runtime-ceilings/context/${encodeURIComponent(`urn:openpc:resource:${selected.platformContextId}`)}`,
    {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(15_000)]),
    },
  ).catch(() => undefined);
  const source = await ownerJson(response, runtimeCeilingSourceSchema, request);
  if (isResponse(source)) return source;
  if (source.platformContextId !== selected.platformContextId)
    return safeProblem('PC-RUNTIME-3007', request);
  if (addition.success) {
    const { targetParticipantId, targetPrivacyDomainId, allocations, grant } = addition.data;
    const response = await fetch(
      `${runtime.publicApiUrl}/api/v1/runtime-ceilings/context/${encodeURIComponent(`urn:openpc:resource:${source.platformContextId}`)}/current/${targetParticipantId}/${targetPrivacyDomainId}`,
      {
        cache: 'no-store',
        headers: publicHeaders(runtime, session),
        signal: AbortSignal.any([request.signal, AbortSignal.timeout(15_000)]),
      },
    ).catch(() => undefined);
    const current = await ownerJson(response, runtimeCeilingViewSchema, request);
    if (isResponse(current)) return current;
    const targets =
      addition.data.factPublicationTargetResourceIds ?? current.factPublicationTargetResourceIds;
    if (
      allocations.length === 0
        ? grant ||
          targets.length <= current.factPublicationTargetResourceIds.length ||
          !current.factPublicationTargetResourceIds.every((id) => targets.includes(id))
        : addition.data.factPublicationTargetResourceIds !== undefined
    )
      return safeProblem('PC-DATA-6007', request);
    if (
      current.platformEpoch !== source.platformEpoch ||
      current.platformDigest !== source.platformDigest ||
      current.targetParticipantId !== targetParticipantId ||
      current.targetPrivacyDomainId !== targetPrivacyDomainId ||
      (!grant && allocations.some(({ binding }) => current.resourceIds.includes(binding)))
    )
      return safeProblem('PC-DATA-6007', request);
    return {
      platformContextId: source.platformContextId,
      targetParticipantId,
      targetPrivacyDomainId,
      resourceIds: grant
        ? current.resourceIds
        : [
            ...new Set([...current.resourceIds, ...allocations.map(({ binding }) => binding)]),
          ].sort(),
      ...(targets.length ? { factPublicationTargetResourceIds: [...targets].sort() } : {}),
      capabilityIds: current.capabilityIds,
      riskClasses: current.riskClasses,
      validUntil: current.validUntil,
      resourceId: reservationId ?? responseIds().requestId,
      expectedPlatformEpoch: source.platformEpoch,
      expectedPlatformDigest: source.platformDigest,
      expectedRevision: '0',
      addition: {
        predecessorId: current.resourceRef.slice(-36),
        predecessorDigest: current.admissionDigest,
        allocations: [...allocations].sort((left, right) => left.id.localeCompare(right.id)),
        ...(grant
          ? {
              kind: 'SCOPED_GRANT' as const,
              capabilityIds: [...grant.capabilityIds].sort(),
              riskClasses: [...grant.riskClasses].sort(),
            }
          : {}),
      },
    };
  }
  const initial = selection.parse(fields);
  return {
    ...initial,
    resourceIds: [...initial.resourceIds].sort(),
    ...(initial.factPublicationTargetResourceIds === undefined
      ? {}
      : {
          factPublicationTargetResourceIds: [...initial.factPublicationTargetResourceIds].sort(),
        }),
    capabilityIds: [...initial.capabilityIds].sort(),
    riskClasses: [...initial.riskClasses].sort(),
    resourceId: reservationId ?? responseIds().requestId,
    expectedPlatformEpoch: source.platformEpoch,
    expectedPlatformDigest: source.platformDigest,
    expectedRevision: '0',
  };
}
