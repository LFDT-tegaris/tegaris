import { createHash } from 'node:crypto';
import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import type { SafeProblem } from '@openpc/ui-shell';
import {
  onboardingActionDigests,
  onboardingActions,
} from '../../../../../../packages/security-kernel/src/onboarding-identifiers';
import {
  hasJsonContentType,
  responseIds,
  localOwnerFetch,
  safeProblem,
  type IdentitySession,
  type LocalConfig,
} from './local-runtime';

export const participantId = '018f0000-0000-7000-8000-000000000101';
export const privacyDomainId = '018f0000-0000-7000-8000-000000000201';
export const checkerPrincipalId = '018f0000-0000-7000-8000-000000000112';
export const participantAction = {
  id: onboardingActions.updateParticipant,
  digest: onboardingActionDigests.updateParticipant,
} as const;
export const principalCreateAction = {
  id: onboardingActions.createMember,
  digest: onboardingActionDigests.createMember,
} as const;
export const approvalCreateAction = {
  id: onboardingActions.createApproval,
  digest: onboardingActionDigests.createApproval,
} as const;
export const approvalDecisionAction = {
  id: onboardingActions.approveRequest,
  digest: onboardingActionDigests.approveRequest,
} as const;
export const approvalUpdateAction = {
  id: onboardingActions.updateApproval,
  digest: onboardingActionDigests.updateApproval,
} as const;

export const digestSchema = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const uuidSchema = z.uuid();
export const timestampSchema = z.string().datetime();
export const urnSchema = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u);

export const publicOperationSchema = z
  .object({
    operationId: uuidSchema,
    actionIntentId: z.string(),
    intentDigest: digestSchema,
    idempotencyKey: z.string(),
    resourceRef: urnSchema,
    revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
    state: z.enum(['ACCEPTED', 'SUCCEEDED']),
    truthState: z.literal('SUCCESS'),
    createdAt: timestampSchema,
    updatedAt: timestampSchema,
  })
  .strict();
export const approvalSchema = z
  .object({
    approvalRequestId: urnSchema,
    actionIntentId: z.string(),
    candidateDigest: digestSchema,
    state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
    makerSubjectRef: urnSchema,
    checkerSubjectRef: urnSchema.nullable(),
    revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
    createdAt: timestampSchema,
    updatedAt: timestampSchema,
  })
  .strict();
export const approvalPageSchema = z
  .object({
    items: z.array(approvalSchema).max(50),
    nextCursor: z.string().nullable(),
    total: z
      .string()
      .regex(/^(?:0|[1-9][0-9]*)$/u)
      .nullable(),
    completeness: z.enum(['COMPLETE', 'UNKNOWN']),
    authorizedEmpty: z.boolean(),
    snapshotRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  })
  .strict();

export function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}

export function digest(value: unknown): string {
  return `sha256:${createHash('sha256').update(canonicalJson(value)).digest('hex')}`;
}

export function contextAdmitted(session: IdentitySession): boolean {
  return (
    z.uuid().safeParse(session.participantId).success &&
    session.contextMode === 'PARTICIPANT' &&
    z.uuid().safeParse(session.privacyDomainId).success &&
    typeof session.principalId === 'string'
  );
}

export function publicHeaders(runtime: LocalConfig, session: IdentitySession, ids = responseIds()) {
  return {
    'Cookie': `__Host-openpc_session=${session.sessionToken}`,
    'OpenPC-API-Version': '1',
    'OpenPC-Participant-ID': `urn:openpc:participant:${session.participantId}`,
    'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${session.privacyDomainId}`,
    'X-Request-ID': ids.requestId,
    'X-Correlation-ID': ids.correlationId,
    'Origin': new URL(runtime.publicApiUrl).origin,
  };
}

export async function csrf(
  runtime: LocalConfig,
  session: IdentitySession,
  actionIntentId: string,
  signal?: AbortSignal,
) {
  const response = await localOwnerFetch(`${runtime.publicApiUrl}/api/v1/session/csrf`, {
    method: 'POST',
    cache: 'no-store',
    headers: {
      'Cookie': `__Host-openpc_session=${session.sessionToken}`,
      'Content-Type': 'application/json',
      'Origin': new URL(runtime.publicApiUrl).origin,
    },
    body: JSON.stringify({ actionIntentId }),
    signal,
  }).catch(() => undefined);
  if (!response?.ok || !hasJsonContentType(response.headers.get('content-type'))) return undefined;
  const value = z
    .object({ csrfToken: z.string().min(32).max(256) })
    .strict()
    .safeParse(await response.json());
  return value.success ? value.data.csrfToken : undefined;
}

export function ownerFailure(response: Response | undefined, request: NextRequest) {
  if (!response) return safeProblem('PC-INTEGRATION-5001', request);
  if (response.status === 409) return safeProblem('PC-RUNTIME-3007', request);
  if (response.status === 412 || response.status === 428)
    return safeProblem('PC-DATA-6007', request);
  if (response.status === 400 || response.status === 422)
    return safeProblem('PC-DATA-6004', request);
  if ([401, 403, 404].includes(response.status)) return safeProblem('PC-AUTH-0005', request);
  return safeProblem('PC-INTEGRATION-5001', request);
}

export async function participantReadVerification(
  response: Response | undefined,
  session: IdentitySession,
  target: string,
) {
  if (response?.status !== 403 || session.contextMode !== 'PARTICIPANT') return undefined;
  const parsed = z
    .object({
      error: z.object({ code: z.literal('PC-AUTH-0005') }),
      requiresStepUp: z.literal(true),
    })
    .safeParse(
      await response
        .clone()
        .json()
        .catch(() => undefined),
    );
  if (!parsed.success) return undefined;
  return NextResponse.json(
    {
      actor: {
        sessionId: session.sessionId,
        principalId: session.principalId,
        participantId: session.participantId,
        privacyDomainId: session.privacyDomainId,
        contextEpoch: session.contextEpoch,
      },
      target,
      requiresStepUp: {
        actionIntentId: onboardingActions.readParticipant,
        actionIntentDigest: onboardingActionDigests.readParticipant,
        resourceId: session.participantId,
        resourceDigest: digest({
          purpose: 'participant-exact-read',
          sessionId: session.sessionId,
          target,
        }),
      },
    },
    { status: 403, headers: { 'Cache-Control': 'no-store' } },
  );
}

export async function logOwnerFailure(stage: string, response: Response | undefined) {
  const body = response
    ? z
        .object({ code: z.string().max(80).optional(), error: z.unknown().optional() })
        .passthrough()
        .safeParse(
          await response
            .clone()
            .json()
            .catch(() => undefined),
        )
    : undefined;
  const nested = z
    .object({ code: z.string().max(80) })
    .passthrough()
    .safeParse(body?.success ? body.data.error : undefined);
  process.stderr.write(
    `OPENPC_PARTICIPANT_WORKBENCH_FAILURE|stage=${stage}|upstream_status=${response?.status ?? 0}|upstream_code=${body?.success ? (body.data.code ?? (nested.success ? nested.data.code : 'unclassified')) : 'unclassified'}\n`,
  );
}

type HandoffReadStage =
  | 'platform-handoff-approval'
  | 'platform-handoff-preparation'
  | 'platform-handoff-readiness'
  | 'platform-handoff-envelope';

function handoffReadFailure(
  stage: HandoffReadStage | undefined,
  response: Response | undefined,
  reason: 'transport' | 'response' | 'schema',
) {
  if (stage)
    process.stderr.write(
      JSON.stringify({
        event: 'openpc.platform-administrator.owner-read-failed',
        stage,
        reason,
        status: response?.status ?? null,
      }) + '\n',
    );
}

export async function ownerJson<T>(
  response: Response | undefined,
  schema: z.ZodType<T>,
  request: NextRequest,
  diagnosticStage?: HandoffReadStage,
): Promise<T | NextResponse<SafeProblem>> {
  if (!response?.ok || !hasJsonContentType(response.headers.get('content-type'))) {
    handoffReadFailure(diagnosticStage, response, response ? 'response' : 'transport');
    if (
      response?.status === 409 &&
      ['application/json', 'application/problem+json'].includes(
        response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase() ?? '',
      )
    ) {
      const problem = await response
        .clone()
        .json()
        .catch(() => undefined);
      if (
        problem?.type === 'https://errors.openpc.local/conflict' &&
        problem.title === 'Selected CIGL profiles are incompatible with the proposed policy' &&
        problem.code === 'PC-DATA-6001' &&
        problem.truthState === 'CONFLICTING' &&
        problem.retryable === false
      ) {
        const safe = ownerFailure(response, request);
        const safeBody: SafeProblem = await safe.json();
        return NextResponse.json<SafeProblem>(
          {
            ...safeBody,
            title: 'Selected CIGL profiles are incompatible with the proposed policy',
          },
          { status: 409, headers: safe.headers },
        );
      }
    }
    return ownerFailure(response, request);
  }
  const parsed = schema.safeParse(await response.json().catch(() => undefined));
  if (!parsed.success) handoffReadFailure(diagnosticStage, response, 'schema');
  return parsed.success ? parsed.data : safeProblem('PC-INTEGRATION-5001', request);
}

export function isResponse(value: unknown): value is NextResponse {
  return value instanceof Response;
}

export async function approval(
  runtime: LocalConfig,
  session: IdentitySession,
  id: string,
  request: NextRequest,
  diagnosticStage?: HandoffReadStage,
) {
  const urn = `urn:openpc:resource:${id}`;
  const response = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/approval-requests/${encodeURIComponent(urn)}`,
    {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: request.signal,
    },
  ).catch(() => undefined);
  const selected = await ownerJson(response, approvalSchema, request, diagnosticStage);
  if (isResponse(selected)) return selected;
  return selected.approvalRequestId === urn
    ? selected
    : safeProblem('PC-INTEGRATION-5001', request);
}

export async function approveGovernanceRequest(
  runtime: LocalConfig,
  session: IdentitySession,
  approvalRequestId: string,
  request: NextRequest,
  options: { readonly allowUnassignedChecker?: boolean } = {},
) {
  const noStoreHeaders = { 'Cache-Control': 'no-store' };
  const current = await approval(runtime, session, approvalRequestId, request);
  if (isResponse(current)) return current;
  if (
    (current.checkerSubjectRef !== `urn:openpc:resource:${session.principalId}` &&
      !(options.allowUnassignedChecker && current.checkerSubjectRef === null)) ||
    current.makerSubjectRef === `urn:openpc:resource:${session.principalId}`
  )
    return safeProblem('PC-AUTH-0005', request);
  if (current.state === 'APPROVED')
    return NextResponse.json({ reconciled: true, approval: current }, { headers: noStoreHeaders });
  if (current.state !== 'REQUESTED') return safeProblem('PC-RUNTIME-3007', request);
  const inputDigest = digest({
    actionIntentId: approvalDecisionAction.id,
    approvalRequestId: current.approvalRequestId,
    candidateDigest: current.candidateDigest,
    expectedRevision: current.revision,
    decision: 'APPROVE',
  });
  if (request.signal.aborted) return safeProblem('PC-INTEGRATION-5001', request);
  const csrfToken = await csrf(runtime, session, approvalDecisionAction.id, request.signal);
  if (request.signal.aborted) return safeProblem('PC-INTEGRATION-5001', request);
  if (!csrfToken) return safeProblem('PC-AUTH-0005', request);
  const ids = responseIds(request);
  const ownerResponse = await localOwnerFetch(
    `${runtime.publicApiUrl}/api/v1/approval-requests/${encodeURIComponent(current.approvalRequestId)}/approve`,
    {
      method: 'POST',
      cache: 'no-store',
      signal: request.signal,
      headers: {
        ...publicHeaders(runtime, session, ids),
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
        'Idempotency-Key': `workbench-approve-${approvalRequestId}`,
        'If-Match': `"${digest({ resourceId: approvalRequestId, revision: current.revision })}"`,
        'X-OpenPC-Action-Intent-Digest': approvalDecisionAction.digest,
        'OpenPC-Action-Intent-Digest': approvalDecisionAction.digest,
      },
      body: JSON.stringify({
        targetRef: current.approvalRequestId,
        actionIntentId: approvalDecisionAction.id,
        actionIntentDigest: approvalDecisionAction.digest,
        inputDigest,
        expectedRevision: current.revision,
        reason: 'Distinct checker approved the immutable Workbench candidate.',
      }),
    },
  ).catch(() => undefined);
  const operation = await ownerJson(ownerResponse, publicOperationSchema, request);
  if (isResponse(operation)) return operation;
  const readback = await approval(runtime, session, approvalRequestId, request);
  if (isResponse(readback) || readback.state !== 'APPROVED')
    return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json(
    { operation, approval: readback },
    { status: 202, headers: noStoreHeaders },
  );
}
