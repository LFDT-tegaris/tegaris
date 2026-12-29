import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { encodeBffSession, openBffPayload, type IdentitySession } from './local-runtime';
import type { GrantReview } from '../../../../lib/workbench-shared/components/grant-workflow-contract';
import {
  mutateGrantWorkbench,
  readGrantWorkbench,
  type GrantOriginalSelector,
} from './local-grant-workbench';

const participantId = '018f0000-0000-7000-8000-000000000101';
const privacyDomainId = '018f0000-0000-7000-8000-000000000201';
const operator: IdentitySession = {
  sessionToken: `${participantId}.018f0000-0000-7000-8000-000000000117`,
  role: 'operator',
  sessionId: '018f0000-0000-7000-8000-000000000117',
  principalId: '018f0000-0000-7000-8000-000000000111',
  participantId,
  contextMode: 'PARTICIPANT',
  privacyDomainId,
  contextEpoch: '2',
  stepUpVerifiedAt: null,
};
const viewer: IdentitySession = {
  ...operator,
  sessionToken: `${participantId}.018f0000-0000-7000-8000-000000000118`,
  role: 'viewer',
  sessionId: '018f0000-0000-7000-8000-000000000118',
  principalId: '018f0000-0000-7000-8000-000000000112',
};
const approvalId = '018f0000-0000-7000-8000-000000000301';
const operationId = '018f0000-0000-7000-8000-000000000501';
const now = '2026-09-12T06:00:00.000000Z';
let root = '';
const original = { ...process.env };

function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}

function sha256(value: unknown): string {
  return `sha256:${createHash('sha256').update(canonicalJson(value)).digest('hex')}`;
}

function request(session: IdentitySession, body: unknown, path = '/api/v1/ui/grant-workbench') {
  const cookieKey = Buffer.from('cookie'.repeat(32));
  return new NextRequest(`http://127.0.0.1:8080${path}`, {
    method: 'POST',
    headers: {
      'cookie': `openpc_local_runtime_session=${encodeBffSession(session, cookieKey)}`,
      'host': '127.0.0.1:8080',
      'origin': 'http://127.0.0.1:8080',
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });
}

function operation(actionIntentId: string, intentDigest: string, idempotencyKey: string) {
  return {
    operationId,
    actionIntentId,
    intentDigest,
    idempotencyKey,
    resourceRef: `urn:openpc:resource:${approvalId}`,
    revision: '1',
    state: 'ACCEPTED',
    truthState: 'SUCCESS',
    createdAt: now,
    updatedAt: now,
  };
}

function approval(candidateDigest: string, state: 'REQUESTED' | 'APPROVED' = 'REQUESTED') {
  return {
    approvalRequestId: `urn:openpc:resource:${approvalId}`,
    actionIntentId: 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1',
    candidateDigest,
    state,
    makerSubjectRef: `urn:openpc:resource:${operator.principalId}`,
    checkerSubjectRef: `urn:openpc:resource:${viewer.principalId}`,
    revision: state === 'REQUESTED' ? '1' : '2',
    createdAt: now,
    updatedAt: now,
  };
}

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'openpc-participant-workbench-'));
  for (const name of ['identity', 'fact', 'policy', 'cookie']) {
    await writeFile(join(root, name), name.repeat(32));
  }
  Object.assign(process.env, {
    OPENPC_LOCAL_RUNTIME: '1',
    OPENPC_PUBLIC_API_INTERNAL_URL: 'http://gateway:8080',
    OPENPC_IDENTITY_INTERNAL_URL: 'http://identity:3001',
    OPENPC_FACT_INTERNAL_URL: 'http://fact:8081',
    OPENPC_POLICY_INTERNAL_URL: 'http://policy:3002',
    OPENPC_OIDC_PUBLIC_AUTHORIZATION_URL: 'http://127.0.0.1:53006/authorize',
    OPENPC_IDENTITY_INTERNAL_TOKEN_FILE: join(root, 'identity'),
    OPENPC_FACT_INTERNAL_TOKEN_FILE: join(root, 'fact'),
    OPENPC_POLICY_INTERNAL_TOKEN_FILE: join(root, 'policy'),
    OPENPC_BFF_COOKIE_KEY_FILE: join(root, 'cookie'),
  });
});

afterEach(async () => {
  vi.restoreAllMocks();
  process.env = { ...original };
  await rm(root, { recursive: true, force: true });
});

const envelopeId = '018f0000-0000-7000-8000-000000000121';
const scope = () => ({
  privacyDomainIds: [privacyDomainId],
  actionIntentIds: ['ACT-PARTICIPANTS_READ_RESOURCE-V1'],
  capabilityIds: [],
  resourceIds: ['*'],
  riskClasses: ['LOW'],
  validFrom: new Date(Date.now() - 60000).toISOString(),
  validUntil: new Date(Date.now() + 600000).toISOString(),
  makerCheckerRequired: true,
  stepUpRequired: true,
  onwardDelegationDepth: 0,
});
const previewInput = () => {
  const permission: Partial<ReturnType<typeof scope>> = scope();
  delete permission.privacyDomainIds;
  return {
    ...permission,
    command: 'PREVIEW_ASSIGN',
    principalId: viewer.principalId,
    authorityEnvelopeId: envelopeId,
    reason: 'Assign bounded audit authority.',
  };
};
async function preview(
  groupId?: string,
  names?: { assignmentId: string; resourceReservationId: string },
  resourceIds?: string[],
) {
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(operator))
    .mockResolvedValueOnce(
      Response.json({
        effect: {
          principalId: viewer.principalId,
          participantId,
          state: 'ACTIVE',
          displayLabel: 'Grant recipient',
          kind: 'USER',
          identityEpoch: '1',
          revision: '2',
        },
        operationId,
      }),
    )
    .mockResolvedValueOnce(
      Response.json({
        effect: {
          ...scope(),
          id: envelopeId,
          participantId,
          validFrom: new Date(Date.now() - 3600000).toISOString(),
          validUntil: null,
          authorityEpoch: '1',
          revision: '1',
          state: 'ACTIVE',
          semanticDigest: `sha256:${'a'.repeat(64)}`,
        },
        operationId: null,
      }),
    );
  const response = await mutateGrantWorkbench(
    request(operator, {
      ...previewInput(),
      ...names,
      ...(groupId ? { groupId } : {}),
      ...(resourceIds ? { resourceIds } : {}),
    }),
  );
  expect(response.status).toBe(201);
  return (await response.json()) as GrantReview;
}
it('binds an explicitly planned assignment and reserved approval to the reviewed grant', async () => {
  const names = {
    assignmentId: '018f0000-0000-7000-8000-000000000811',
    resourceReservationId: '018f0000-0000-7000-8000-000000000812',
  };
  const value = await preview(undefined, names);
  expect(
    openBffPayload(value.reviewToken, Buffer.from('cookie'.repeat(32)), 'grant-review'),
  ).toMatchObject({
    resourceReservationId: names.resourceReservationId,
    proposedGrant: {
      id: names.assignmentId,
      principalId: viewer.principalId,
      authorityEnvelopeId: envelopeId,
    },
  });
});
function proposal(prepared: Awaited<ReturnType<typeof preview>>) {
  return {
    proposedGrant: prepared.review.proposedGrant,
    candidateDigest: prepared.review.candidateDigest,
    expectedRevision: prepared.review.expectedRevision,
    mutation: 'CREATE',
    kind: 'assignment',
    resourceId: prepared.review.proposedGrant.id,
    state: 'PROPOSED',
    expiresAt: new Date(Date.now() + 600000).toISOString(),
  };
}

it('binds the exact grant candidate to its session, context and distinct token purpose', async () => {
  const groupId = '018f0000-0000-7000-8000-000000000777';
  const value = await preview(groupId);
  expect(value.review.proposedGrant).toMatchObject({ groupId });
  const expected = { ...value.review.proposedGrant, assignmentId: value.review.proposedGrant.id };
  expect(value.review.candidateDigest).toBe(sha256(expected));
  const decoded = openBffPayload(
    value.reviewToken,
    Buffer.from('cookie'.repeat(32)),
    'grant-review',
  );
  expect(decoded).toMatchObject({ sessionId: operator.sessionId, contextEpoch: '2' });
  expect(
    openBffPayload(value.reviewToken, Buffer.from('cookie'.repeat(32)), 'participant-review'),
  ).toBeUndefined();
  vi.restoreAllMocks();
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ ...operator, contextEpoch: '3' }));
  expect(
    (
      await mutateGrantWorkbench(
        request(operator, { command: 'SUBMIT', reviewToken: value.reviewToken }),
      )
    ).status,
  ).toBe(412);
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('requires real proposal readback after staging denial before creating an approval', async () => {
  const value = await preview();
  vi.restoreAllMocks();
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(operator))
    .mockResolvedValueOnce(Response.json({ csrfToken: 'a'.repeat(43) }))
    .mockResolvedValueOnce(Response.json({}, { status: 403 }))
    .mockResolvedValueOnce(Response.json({}, { status: 404 }));
  expect(
    (
      await mutateGrantWorkbench(
        request(operator, { command: 'SUBMIT', reviewToken: value.reviewToken }),
      )
    ).status,
  ).toBe(404);
  expect(fetch).toHaveBeenCalledTimes(4);
  expect(fetch.mock.calls.some(([url]) => String(url).includes('/approval-requests'))).toBe(false);
});

it.each([false, true])(
  'submits the exact visible grant and binds approval (large finite review=%s)',
  async (large) => {
    const resources = large
      ? Array.from(
          { length: 80 },
          (_, i) => `018f0000-0000-7000-8000-${String(i + 1000).padStart(12, '0')}`,
        )
      : undefined;
    const value = await preview(undefined, undefined, resources);
    if (large)
      expect(
        Buffer.byteLength(JSON.stringify({ command: 'SUBMIT', reviewToken: value.reviewToken })),
      ).toBeGreaterThan(4096);
    vi.restoreAllMocks();
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json(operator))
      .mockResolvedValueOnce(Response.json({ csrfToken: 'a'.repeat(43) }))
      .mockResolvedValueOnce(Response.json({}, { status: 403 }))
      .mockResolvedValueOnce(Response.json(proposal(value)))
      .mockResolvedValueOnce(Response.json({ csrfToken: 'a'.repeat(43) }))
      .mockResolvedValueOnce(
        Response.json(
          operation(
            'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1',
            value.review.candidateDigest,
            'role-request',
          ),
        ),
      )
      .mockResolvedValueOnce(Response.json(approval(value.review.candidateDigest)));
    const result = await mutateGrantWorkbench(
      request(operator, { command: 'SUBMIT', reviewToken: value.reviewToken }),
    );
    expect(result.status).toBe(202);
    expect(await result.json()).toMatchObject({
      approval: { candidateDigest: value.review.candidateDigest },
      review: value.review,
    });
  },
);

it('shows checker the owner proposal and refuses approval after proposal access is lost', async () => {
  const value = await preview();
  vi.restoreAllMocks();
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(viewer))
    .mockResolvedValueOnce(
      Response.json({
        items: [approval(value.review.candidateDigest)],
        nextCursor: null,
        total: '1',
        completeness: 'COMPLETE',
        authorizedEmpty: false,
        snapshotRevision: '1',
      }),
    )
    .mockResolvedValueOnce(Response.json(proposal(value)));
  const result = await readGrantWorkbench(request(viewer, {}));
  expect(result?.status).toBe(200);
  expect(await result!.json()).toMatchObject({
    approvals: [{ proposal: { proposedGrant: { principalId: viewer.principalId } } }],
  });
  vi.restoreAllMocks();
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(viewer))
    .mockResolvedValueOnce(Response.json(approval(value.review.candidateDigest)))
    .mockResolvedValueOnce(Response.json({}, { status: 404 }));
  const denied = await mutateGrantWorkbench(
    request(viewer, {
      command: 'APPROVE',
      approvalRequestId: approvalId,
      candidateDigest: value.review.candidateDigest,
    }),
  );
  expect(denied.status).toBe(404);
  expect(fetch).toHaveBeenCalledTimes(3);
});

it('preserves a lost write response as ambiguity without fabricating an effect', async () => {
  const value = await preview();
  vi.restoreAllMocks();
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(operator))
    .mockResolvedValueOnce(Response.json(approval(value.review.candidateDigest, 'APPROVED')))
    .mockResolvedValueOnce(Response.json({ csrfToken: 'a'.repeat(43) }))
    .mockRejectedValueOnce(new TypeError('response lost'));
  const response = await mutateGrantWorkbench(
    request(operator, {
      command: 'COMMIT',
      reviewToken: value.reviewToken,
      approvalRequestId: approvalId,
    }),
  );
  expect(await response.json()).toEqual({
    truthState: 'WRITE_AMBIGUITY',
    grantId: value.review.proposedGrant.id,
    kind: 'assignment',
    reconciliation: 'READ_AUTHORITATIVE_EFFECT',
  });
});

it('rejects an inactive target before producing a sealed review or staging any grant', async () => {
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(operator))
    .mockResolvedValueOnce(
      Response.json({
        effect: {
          principalId: viewer.principalId,
          participantId,
          state: 'SUSPENDED',
          displayLabel: 'Grant recipient',
          kind: 'USER',
          identityEpoch: '1',
          revision: '2',
        },
        operationId,
      }),
    );
  const result = await mutateGrantWorkbench(request(operator, previewInput()));
  expect(result.status).toBe(412);
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('rejects an oversized grant command before staging or owner mutation', async () => {
  const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(operator));
  const r = await mutateGrantWorkbench(
    request(operator, { command: 'SUBMIT', reviewToken: 'x'.repeat(73728) }),
  );
  expect(r.status).toBe(400);
  expect(fetch).toHaveBeenCalledTimes(1);
});

describe('original grant custody readback', () => {
  const grantId = '018f0000-0000-7000-8000-000000000901';
  function fixture(
    kind: 'assignment' | 'delegation' = 'assignment',
    mutation: 'CREATE' | 'REVOKE' = 'CREATE',
  ) {
    const permission = scope();
    const common = {
      ...permission,
      id: grantId,
      participantId,
      state: mutation === 'CREATE' ? 'ACTIVE' : 'REVOKED',
      delegationEpoch: '0',
      scopeDigest: sha256({ participantId, ...permission }),
    };
    const proposedGrant =
      kind === 'assignment'
        ? { ...common, principalId: viewer.principalId, authorityEnvelopeId: envelopeId }
        : {
            ...common,
            parentId: envelopeId,
            granteeId: viewer.principalId,
            grantorId: operator.principalId,
          };
    const candidateDigest =
      mutation === 'REVOKE'
        ? sha256({ kind, targetId: grantId })
        : sha256({
            ...proposedGrant,
            ...(kind === 'assignment' ? { assignmentId: grantId } : { delegationId: grantId }),
          });
    const selector: GrantOriginalSelector = {
      principalId: operator.principalId,
      participantId,
      privacyDomainId,
      phase: 'COMMIT',
      kind,
      mutation,
      grantId,
      candidateDigest,
      expectedRevision: mutation === 'CREATE' ? '0' : '2',
      approvalRequestId: approvalId,
    };
    return {
      selector,
      detail: {
        proposedGrant,
        candidateDigest,
        resourceId: grantId,
        kind,
        mutation,
        expectedRevision: selector.expectedRevision,
        state: 'CONSUMED',
        expiresAt: '2020-01-01T00:00:00.000Z',
      },
      head: {
        effect: { ...proposedGrant, state: 'REVOKED', delegationEpoch: '8' },
        revision: '9',
        operationId,
      },
      currentApproval: {
        ...approval(candidateDigest, 'APPROVED'),
        actionIntentId:
          mutation === 'CREATE'
            ? 'ACT-PARTICIPANT_CREATE_MEMBER-V1'
            : 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1',
      },
    };
  }
  function query(value: GrantOriginalSelector) {
    return new URLSearchParams({
      originalPrincipalId: value.principalId,
      originalParticipantId: value.participantId,
      originalPrivacyDomainId: value.privacyDomainId,
      originalPhase: value.phase,
      originalKind: value.kind,
      originalMutation: value.mutation,
      originalGrantId: value.grantId,
      originalCandidateDigest: value.candidateDigest,
      originalRevision: value.expectedRevision,
      ...(value.approvalRequestId ? { originalApprovalRequestId: value.approvalRequestId } : {}),
    });
  }
  function readRequest(value: GrantOriginalSelector, session = operator, params = query(value)) {
    return new NextRequest(`http://127.0.0.1:8080/api/v1/ui/grant-workbench?${params}`, {
      headers: {
        cookie: `openpc_local_runtime_session=${encodeBffSession(session, Buffer.from('cookie'.repeat(32)))}`,
      },
    });
  }
  function owners(
    value: ReturnType<typeof fixture>,
    options: {
      session?: IdentitySession;
      drift?: Partial<IdentitySession>;
      detail?: unknown;
      head?: unknown;
      currentApproval?: unknown;
      missing?: boolean;
    } = {},
  ) {
    let validated = 0;
    const session = options.session ?? operator;
    return vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      const path = decodeURIComponent(new URL(String(url)).pathname);
      if (path === '/internal/v1/local/session/validate') {
        validated++;
        expect(JSON.parse(String(init?.body)).sessionToken).toBe(session.sessionToken);
        return Response.json({ ...session, ...(validated > 1 ? options.drift : {}) });
      }
      expect(init?.method ?? 'GET').toBe('GET');
      if (path.includes('/grant-proposals/')) {
        expect(path.endsWith(value.selector.candidateDigest)).toBe(true);
        return options.missing
          ? new Response(null, { status: 404 })
          : Response.json(options.detail ?? value.detail);
      }
      if (path.includes('/approval-requests/'))
        return Response.json(options.currentApproval ?? value.currentApproval);
      if (path.endsWith(`/${grantId}`)) return Response.json(options.head ?? value.head);
      throw new Error('Unexpected original grant transport owner');
    });
  }
  it.each([
    ['assignment', 'CREATE'],
    ['assignment', 'REVOKE'],
    ['delegation', 'CREATE'],
    ['delegation', 'REVOKE'],
  ] as const)(
    'reads exact consumed %s %s without replay and labels a newer head separately',
    async (kind, mutation) => {
      const value = fixture(kind, mutation),
        fetcher = owners(value);
      const response = await readGrantWorkbench(readRequest(value.selector));
      expect(response?.status).toBe(200);
      expect(response?.headers.get('cache-control')).toBe('no-store');
      const result = await response!.json();
      expect(result.original).toEqual({
        selector: value.selector,
        outcome: 'CONSUMED',
        candidateState: 'CONSUMED',
        approvalState: 'APPROVED',
        currentGrant: value.head,
      });
      expect(result.original.operationId).toBeUndefined();
      expect(
        fetcher.mock.calls.filter(([url]) => String(url).includes('/session/validate')),
      ).toHaveLength(2);
      expect(fetcher.mock.calls.some(([url]) => String(url).includes('/session/csrf'))).toBe(false);
    },
  );
  it.each([
    'PROPOSED',
    'APPROVAL_REQUESTED',
    'APPROVED',
    'EXPIRED',
    'CANCELLED',
    'unknown-private-state',
  ])(
    'preserves %s as unresolved without using a current-head operation as proof',
    async (state) => {
      const value = fixture();
      owners(value, { detail: { ...value.detail, state } });
      const response = await readGrantWorkbench(readRequest(value.selector));
      expect(response?.status).toBe(200);
      const result = await response!.json();
      expect(result.original.outcome).toBe('UNRESOLVED');
      expect(result.original.currentGrant).toBeUndefined();
      expect(JSON.stringify(result)).not.toContain('unknown-private-state');
    },
  );
  it.each(['principalId', 'participantId', 'privacyDomainId'] as const)(
    'denies a foreign selector %s before public reads',
    async (field) => {
      const value = fixture(),
        fetcher = owners(value);
      const response = await readGrantWorkbench(
        readRequest({ ...value.selector, [field]: grantId }),
      );
      expect(response?.ok).toBe(false);
      expect(fetcher).toHaveBeenCalledTimes(1);
    },
  );
  it.each([
    { resourceId: envelopeId },
    { candidateDigest: `sha256:${'f'.repeat(64)}` },
    { kind: 'delegation' },
    { mutation: 'REVOKE' },
    { expectedRevision: '1' },
  ])('denies a substituted original proposal tuple %#', async (changed) => {
    const value = fixture();
    owners(value, { detail: { ...value.detail, ...changed } });
    expect((await readGrantWorkbench(readRequest(value.selector)))?.ok).toBe(false);
  });
  it.each(['id', 'participantId', 'privacyDomainIds'] as const)(
    'denies a foreign current grant %s',
    async (field) => {
      const value = fixture();
      owners(value, {
        head: {
          ...value.head,
          effect: {
            ...value.head.effect,
            [field]: field === 'privacyDomainIds' ? [grantId] : envelopeId,
          },
        },
      });
      expect((await readGrantWorkbench(readRequest(value.selector)))?.ok).toBe(false);
    },
  );
  it.each([
    'sessionId',
    'principalId',
    'participantId',
    'privacyDomainId',
    'contextEpoch',
    'contextMode',
  ] as const)('fences raw session %s after native readback', async (field) => {
    const value = fixture();
    owners(value, {
      drift: {
        [field]: field === 'contextEpoch' ? '9' : field === 'contextMode' ? 'PLATFORM' : grantId,
      },
    });
    expect((await readGrantWorkbench(readRequest(value.selector)))?.ok).toBe(false);
  });
  it('allows only observation from a current replacement session with the same principal and scope', async () => {
    const value = fixture(),
      session = {
        ...operator,
        sessionId: grantId,
        sessionToken: `${participantId}.${grantId}`,
        contextEpoch: '3',
      };
    owners(value, { session });
    const response = await readGrantWorkbench(readRequest(value.selector, session));
    expect(response?.status).toBe(200);
    expect(await response!.json()).toMatchObject({
      actor: { sessionId: grantId },
      original: { outcome: 'CONSUMED' },
    });
  });
  it.each([
    { candidateDigest: `sha256:${'e'.repeat(64)}` },
    { makerSubjectRef: `urn:openpc:resource:${viewer.principalId}` },
    { approvalRequestId: `urn:openpc:resource:${grantId}` },
  ])('denies substituted known approval metadata %#', async (changed) => {
    const value = fixture();
    owners(value, { currentApproval: { ...value.currentApproval, ...changed } });
    expect((await readGrantWorkbench(readRequest(value.selector)))?.ok).toBe(false);
  });
  it('keeps a missing original as unavailable, never as proof that no command was sent', async () => {
    const value = fixture();
    owners(value, { missing: true });
    const response = await readGrantWorkbench(readRequest(value.selector));
    expect(response?.status).toBe(404);
    expect(JSON.stringify(await response!.json())).not.toContain('CONSUMED');
  });
  it.each(['-1', '01', '18446744073709551616', 'not-a-revision'])(
    'rejects invalid original revision %s',
    async (revision) => {
      const value = fixture(),
        fetcher = owners(value);
      const response = await readGrantWorkbench(
        readRequest({ ...value.selector, expectedRevision: revision }),
      );
      expect(response?.ok).toBe(false);
      expect(fetcher).toHaveBeenCalledTimes(1);
    },
  );
  it.each(['cursor', 'grantId', 'approvalRequestId', 'unexpected'])(
    'denies mixed original selector with %s',
    async (field) => {
      const value = fixture(),
        params = query(value.selector),
        fetcher = owners(value);
      params.set(field, grantId);
      expect((await readGrantWorkbench(readRequest(value.selector, operator, params)))?.ok).toBe(
        false,
      );
      expect(fetcher).toHaveBeenCalledTimes(1);
    },
  );
});
