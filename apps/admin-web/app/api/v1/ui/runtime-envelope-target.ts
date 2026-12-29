import type { NextRequest } from 'next/server';
import { z } from 'zod';
import { runtimeInvocationCapabilities } from '../../../../../../packages/security-kernel/src/runtime-invocation-capabilities';
import { ownerJson, isResponse, uuidSchema, digestSchema } from './local-governance-api';
import { safeProblem, type IdentitySession, type LocalConfig } from './local-runtime';

export const runtimeEnvelopeEffect = z
  .object({
    id: uuidSchema,
    participantId: uuidSchema,
    state: z.enum(['DRAFT', 'SUBMITTED', 'APPROVED', 'ACTIVE', 'SUPERSEDED', 'REVOKED']),
    authorityEpoch: z.string().regex(/^(0|[1-9][0-9]*)$/u),
    revision: z
      .string()
      .regex(/^(0|[1-9][0-9]*)$/u)
      .optional(),
    capabilityIds: z.array(z.enum(runtimeInvocationCapabilities)).optional(),
    resourceIds: z.array(z.string()),
    privacyDomainIds: z.array(uuidSchema),
    validFrom: z.coerce.date(),
    validUntil: z.coerce.date().nullable(),
    makerCheckerRequired: z.boolean(),
    stepUpRequired: z.boolean(),
    semanticDigest: digestSchema,
  })
  .passthrough();

export const runtimeEnvelopeReadback = z.strictObject({
  effect: runtimeEnvelopeEffect,
  operationId: uuidSchema.nullable(),
});

/** Resolve a normal lifecycle review from its actual target, retaining the
 * issuer's authenticated privacy context at the owning read boundary. */
export async function readRuntimeEnvelopeTarget(
  runtime: LocalConfig,
  session: IdentitySession,
  request: NextRequest,
  input: { envelopeId: string; targetParticipantId?: string; targetPrivacyDomainId?: string },
  expectedState: 'DRAFT' | 'APPROVED' | 'HISTORY',
) {
  const target = input.targetParticipantId ?? session.participantId;
  const result = await ownerJson(
    await fetch(`${runtime.publicApiUrl}/v1/participants/${target}/envelopes/${input.envelopeId}`, {
      cache: 'no-store',
      headers: {
        'Authorization': `Bearer ${session.sessionToken}`,
        'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${session.privacyDomainId}`,
      },
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(15_000)]),
    }).catch(() => undefined),
    runtimeEnvelopeReadback,
    request,
  );
  if (isResponse(result)) return result;
  const row = result.effect;
  if (
    row.id !== input.envelopeId ||
    row.participantId !== target ||
    (expectedState === 'HISTORY'
      ? !['ACTIVE', 'SUPERSEDED', 'REVOKED', 'APPROVED'].includes(row.state)
      : row.state !== expectedState) ||
    row.privacyDomainIds.length !== 1 ||
    (input.targetPrivacyDomainId !== undefined &&
      row.privacyDomainIds[0] !== input.targetPrivacyDomainId)
  )
    return safeProblem('PC-AUTH-0005', request);
  return result;
}

export const runtimeEnvelopeCheckerOptions = z
  .array(
    z.strictObject({
      principalId: uuidSchema,
      displayName: z.string().min(1),
    }),
  )
  .max(50);

/** A visible selection from current owner metadata, never a fixture identity. */
export function selectRuntimeEnvelopeChecker(
  options: z.infer<typeof runtimeEnvelopeCheckerOptions>,
  maker: string,
  requested?: string,
) {
  const eligible = options.filter((row) => row.principalId !== maker);
  const selected = requested ?? (eligible.length === 1 ? eligible[0]?.principalId : undefined);
  return eligible.some((row) => row.principalId === selected) ? selected : undefined;
}
