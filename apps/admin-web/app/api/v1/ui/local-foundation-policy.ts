import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';

import {
  foundationConfirmationAction,
  foundationOperatorCount,
  foundationPolicyAdministration,
} from '../../../../../../packages/security-kernel/src/foundation-policy-contract';
import { approvalCandidateResponseSchema } from '../../../../../../services/module-registry/src/approval-candidate-contract';
import {
  approval,
  approvalCreateAction,
  approvalDecisionAction,
  approvalPageSchema,
  approveGovernanceRequest,
  csrf,
  digest,
  isResponse,
  ownerJson,
  publicHeaders,
  publicOperationSchema,
} from './local-governance-api';
import {
  authenticated,
  hasJsonContentType,
  localOwnerFetch,
  localRuntimeConfig,
  parsePublicCommand,
  safeProblem,
  sameOrigin,
} from './local-runtime';
import { platformSession } from './local-rpc-access-workbench';

const commandSchema = z.discriminatedUnion('command', [
  z.strictObject({ command: z.literal('READ') }),
  z.strictObject({ command: z.literal('LIST_UPDATES'), cursor: z.string().max(2048).optional() }),
  z.strictObject({ command: z.literal('REVIEW_UPDATE'), approvalId: z.uuidv7() }),
  z.strictObject({ command: z.literal('APPROVE_UPDATE'), approvalId: z.uuidv7() }),
  z.strictObject({
    command: z.literal('PROPOSE_UPDATE'),
    predecessorDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    readActions: z.array(z.string()).max(256),
    approvalActions: z.array(z.string()).max(256),
    mutations: z.array(z.tuple([z.string(), z.string()])).max(256),
    idempotencyKey: z.string().min(1).max(128),
  }),
  z.strictObject({
    command: z.literal('REQUEST_UPDATE_APPROVAL'),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    idempotencyKey: z.string().min(1).max(128),
  }),
  z.strictObject({
    command: z.literal('ACTIVATE_UPDATE'),
    policyId: z.uuidv7(),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    expectedRevision: z.string().regex(/^[1-9][0-9]*$/u),
    approvalRequestId: z.uuidv7(),
    idempotencyKey: z.string().min(1).max(128),
  }),
  z.strictObject({ command: z.literal('CONFIRM_OPTIONS') }),
  z.strictObject({
    command: z.literal('CONFIRM'),
    intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    challenge: z.string().min(32).max(256),
    assertion: z.string().min(1).max(32768),
  }),
]);
const stateSchema = z.strictObject({
  state: z.enum(['PENDING', 'ACTIVE']),
  policyId: z.uuidv7(),
  revision: z.number().int().positive(),
  updateActionDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  factRequirement: z.literal('NOT_REQUIRED'),
  installationId: z.uuidv7(),
  installationDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  platformContextId: z.uuidv7(),
  signerKeyId: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  validFrom: z.iso.datetime(),
  validUntil: z.iso.datetime(),
  readActions: z.array(z.string()),
  approvalActions: z.array(z.string()),
  mutations: z.array(z.strictObject({ operation: z.string(), action: z.string() })),
  confirmations: z.number().int().min(0).max(foundationOperatorCount),
  confirmed: z.boolean(),
});
const optionsSchema = z.strictObject({
  challenge: z.string().min(32).max(256),
  intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  rpId: z.string().min(1),
  credentialIds: z.array(z.string().min(1)).length(1),
  userVerification: z.literal('required'),
});

export async function foundationPolicyWorkbench(request: NextRequest) {
  if (!sameOrigin(request) || !hasJsonContentType(request.headers.get('content-type')))
    return safeProblem('PC-AUTH-0002', request);
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-AUTH-0005', request);
  let session = await authenticated(request, runtime);
  if (!session || session.contextMode !== 'PLATFORM') return safeProblem('PC-AUTH-0005', request);
  const parsed = commandSchema.safeParse(parsePublicCommand(await request.text(), 65536));
  if (!parsed.success) return safeProblem('PC-DATA-6004', request);
  const command = parsed.data;
  if (
    command.command.endsWith('_UPDATE') ||
    command.command === 'LIST_UPDATES' ||
    command.command === 'REQUEST_UPDATE_APPROVAL'
  ) {
    const scoped = await platformSession(runtime, session, request);
    if (!scoped) return safeProblem('PC-AUTH-0005', request);
    if (isResponse(scoped)) return scoped;
    session = scoped;
  }
  if (command.command === 'LIST_UPDATES') {
    const query = new URLSearchParams({
      limit: '25',
      sort: '-updatedAt',
      filter: `actionIntentId:eq:${foundationPolicyAdministration.updateAction}`,
    });
    if (command.cursor) query.set('cursor', command.cursor);
    const page = await ownerJson(
      await localOwnerFetch(`${runtime.publicApiUrl}/api/v1/approval-requests?${query}`, {
        cache: 'no-store',
        headers: publicHeaders(runtime, session),
      }).catch(() => undefined),
      approvalPageSchema,
      request,
    );
    if (isResponse(page)) return page;
    return NextResponse.json(
      {
        items: page.items.filter(
          (item) => item.actionIntentId === foundationPolicyAdministration.updateAction,
        ),
        nextCursor: page.nextCursor,
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  }
  if (command.command === 'REVIEW_UPDATE' || command.command === 'APPROVE_UPDATE') {
    const selected = await approval(runtime, session, command.approvalId, request);
    if (isResponse(selected)) return selected;
    if (selected.actionIntentId !== foundationPolicyAdministration.updateAction)
      return safeProblem('PC-AUTH-0002', request);
    const candidate = await ownerJson(
      await localOwnerFetch(
        `${runtime.publicApiUrl}/api/v1/approval-requests/${encodeURIComponent(selected.approvalRequestId)}/candidate`,
        {
          cache: 'no-store',
          headers: publicHeaders(runtime, session),
        },
      ).catch(() => undefined),
      approvalCandidateResponseSchema,
      request,
    );
    if (isResponse(candidate)) return candidate;
    if (
      candidate.catalogOperationId !== foundationPolicyAdministration.updateOperation ||
      candidate.candidateDigest !== selected.candidateDigest ||
      candidate.approvalRequestId !== selected.approvalRequestId
    )
      return safeProblem('PC-AUTH-0002', request);
    if (command.command === 'APPROVE_UPDATE')
      return approveGovernanceRequest(runtime, session, command.approvalId, request, {
        allowUnassignedChecker: true,
      });
    return NextResponse.json(
      {
        approval: selected,
        candidate,
        actorId: session.principalId,
        approvalStepUp: {
          actionIntentId: approvalDecisionAction.id,
          actionIntentDigest: approvalDecisionAction.digest,
          resourceId: command.approvalId,
          resourceDigest: digest({
            actionIntentId: approvalDecisionAction.id,
            approvalRequestId: selected.approvalRequestId,
            candidateDigest: selected.candidateDigest,
            expectedRevision: selected.revision,
            decision: 'APPROVE',
          }),
        },
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  }
  if (command.command === 'REQUEST_UPDATE_APPROVAL') {
    const token = await csrf(runtime, session, approvalCreateAction.id);
    if (!token) return safeProblem('PC-AUTH-0005', request);
    const operation = await ownerJson(
      await localOwnerFetch(`${runtime.publicApiUrl}/api/v1/approval-requests`, {
        method: 'POST',
        cache: 'no-store',
        headers: {
          ...publicHeaders(runtime, session),
          'Content-Type': 'application/json',
          'X-CSRF-Token': token,
          'Idempotency-Key': `${command.idempotencyKey}-approval`,
          'X-OpenPC-Action-Intent-Digest': approvalCreateAction.digest,
        },
        body: JSON.stringify({
          actionIntentId: approvalCreateAction.id,
          actionIntentDigest: approvalCreateAction.digest,
          candidateDigest: command.candidateDigest,
          makerSubjectRef: `urn:openpc:resource:${session.principalId}`,
          checkerSubjectRef: null,
          reason: 'Review the proposed administrative foundation policy.',
        }),
      }).catch(() => undefined),
      publicOperationSchema,
      request,
    );
    if (isResponse(operation)) return operation;
    return NextResponse.json(
      { approvalId: operation.resourceRef.slice(-36) },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  }
  const token = await csrf(runtime, session, foundationConfirmationAction);
  if (!token) return safeProblem('PC-AUTH-0005', request);
  const origin = new URL(runtime.publicApiUrl);
  const update = command.command === 'PROPOSE_UPDATE' || command.command === 'ACTIVATE_UPDATE';
  const response = await localOwnerFetch(
    `${runtime.identityUrl}/internal/v1/local/foundation-policy${update ? (command.command === 'PROPOSE_UPDATE' ? '/proposal' : '/activate') : ''}`,
    {
      method: 'POST',
      cache: 'no-store',
      headers: {
        'Authorization': `Bearer ${runtime.identityToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sessionToken: session.sessionToken,
        csrfToken: token,
        origin: origin.origin,
        host: origin.host,
        ...(command.command === 'PROPOSE_UPDATE'
          ? {
              proposal: {
                predecessorDigest: command.predecessorDigest,
                readActions: command.readActions,
                approvalActions: command.approvalActions,
                mutations: command.mutations,
                idempotencyKey: command.idempotencyKey,
              },
            }
          : command.command === 'ACTIVATE_UPDATE'
            ? {
                activation: {
                  policyId: command.policyId,
                  candidateDigest: command.candidateDigest,
                  expectedRevision: command.expectedRevision,
                  approvalRequestId: command.approvalRequestId,
                  idempotencyKey: command.idempotencyKey,
                },
              }
            : { request: command }),
      }),
    },
  ).catch(() => undefined);
  if (!response?.ok) return safeProblem('PC-AUTH-0005', request);
  const raw: unknown = await response.json().catch(() => undefined);
  if (update) {
    const schema =
      command.command === 'PROPOSE_UPDATE'
        ? z.strictObject({
            policyId: z.uuidv7(),
            candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
            expectedRevision: z.string(),
            candidate: z.record(z.string(), z.unknown()),
            actionIntentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
          })
        : z.strictObject({
            policyId: z.uuidv7(),
            revision: z.number().int().positive(),
            digest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
          });
    const result = schema.safeParse(raw);
    return result.success
      ? NextResponse.json(result.data, { headers: { 'Cache-Control': 'no-store' } })
      : safeProblem('PC-INTEGRATION-5001', request);
  }
  const result =
    parsed.data.command === 'CONFIRM_OPTIONS'
      ? optionsSchema.safeParse(raw)
      : stateSchema.safeParse(raw);
  if (!result.success) return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json(result.data, { headers: { 'Cache-Control': 'no-store' } });
}
