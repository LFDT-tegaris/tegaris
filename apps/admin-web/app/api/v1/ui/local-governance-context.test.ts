import { NextRequest } from 'next/server';
import { afterEach, expect, it, vi } from 'vitest';
import { approval, contextAdmitted, ownerJson } from './local-governance-api';
import { z } from 'zod';
import type { IdentitySession, LocalConfig } from './local-runtime';

it('forwards only the closed CIGL compatibility diagnostic and never arbitrary owner details', async () => {
  const request = new NextRequest('https://browser.example.test/api/v1/ui/transaction-workbench');
  const title = 'Selected CIGL profiles are incompatible with the proposed policy';
  const upstream = {
    type: 'https://errors.openpc.local/conflict',
    title,
    code: 'PC-DATA-6001',
    truthState: 'CONFLICTING',
    retryable: false,
    privateDetail: 'PRIVATE_SOURCE_PAYLOAD',
  };
  const response = await ownerJson(
    Response.json(upstream, {
      status: 409,
      headers: { 'Content-Type': 'application/problem+json; charset=utf-8' },
    }),
    z.object({}),
    request,
  );
  expect(response).toBeInstanceOf(Response);
  const body = await (response as Response).json();
  expect(body).toMatchObject({
    title,
    type: upstream.type,
    code: 'PC-RUNTIME-3007',
    truthState: 'FAILED',
    retryable: false,
  });
  expect(JSON.stringify(body)).not.toContain(upstream.privateDetail);
  const nonJson = await ownerJson(
    Response.json(upstream, { status: 409, headers: { 'Content-Type': 'text/plain' } }),
    z.object({}),
    request,
  );
  expect((await (nonJson as Response).json()).title).not.toBe(title);
  for (const changed of [
    { ...upstream, title: upstream.privateDetail },
    { ...upstream, code: 'PC-AUTH-0005' },
    { ...upstream, truthState: 'DENIED' },
    { ...upstream, retryable: true },
  ]) {
    const rejected = await ownerJson(
      Response.json(changed, { status: 409 }),
      z.object({}),
      request,
    );
    const generic = await (rejected as Response).json();
    expect(generic.title).not.toBe(title);
    expect(JSON.stringify(generic)).not.toContain(upstream.privateDetail);
  }
});

it('admits actual selected Participant contexts beyond the old fixture IDs and rejects Platform or incomplete contexts', () => {
  for (const suffix of ['101', '102']) {
    const session = {
      participantId: `018f0000-0000-7000-8000-000000000${suffix}`,
      privacyDomainId: `018f0000-0000-7000-8000-000000000${suffix === '101' ? '201' : '202'}`,
      principalId: '018f0000-0000-7000-8000-000000000111',
      contextMode: 'PARTICIPANT',
    } as IdentitySession;
    expect(contextAdmitted(session)).toBe(true);
    expect(contextAdmitted({ ...session, contextMode: 'PLATFORM' })).toBe(false);
    expect(contextAdmitted({ ...session, privacyDomainId: undefined })).toBe(false);
    expect(contextAdmitted({ ...session, participantId: 'unverified' })).toBe(false);
  }
});

// The reader receives an already-selected context. These inert fixtures exercise
// public transport forwarding, not authentication or business approval authority.
// Only external HTTP is mocked; the installed owner wrapper and parser stay real.
const id = (suffix: number) => `018f0000-0000-7000-8000-${String(suffix).padStart(12, '0')}`;
const selectedApprovalId = id(801);
const requestId = id(501);
const correlationId = id(502);
const privateMarker = 'PRIVATE_APPROVAL_OWNER_RESPONSE_OR_TRANSPORT_DETAIL';
const uuidV7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const runtime = { publicApiUrl: 'https://owner.example.test' } as LocalConfig;
const selectedContext: IdentitySession = {
  sessionToken: 'transport-only-test-session',
  role: 'viewer',
  sessionId: id(321),
  principalId: id(322),
  participantId: id(323),
  privacyDomainId: id(324),
  contextMode: 'PARTICIPANT',
  contextEpoch: '2',
  stepUpVerifiedAt: null,
};
function readRequest(signal?: AbortSignal) {
  return new NextRequest('https://admin.example.test/api/v1/ui/participant-bootstrap', {
    method: 'POST',
    headers: { 'X-Request-ID': requestId, 'X-Correlation-ID': correlationId },
    ...(signal ? { signal } : {}),
  });
}
function ownerApproval(selected = selectedApprovalId, state = 'REQUESTED') {
  return {
    approvalRequestId: `urn:openpc:resource:${selected}`,
    actionIntentId: 'ACT-PARTICIPANTS_CREATE_RESOURCE-V1',
    candidateDigest: `sha256:${'a'.repeat(64)}`,
    state,
    makerSubjectRef: `urn:openpc:resource:${id(325)}`,
    checkerSubjectRef: `urn:openpc:resource:${selectedContext.principalId}`,
    revision: '7',
    createdAt: '2026-10-09T00:00:00.000Z',
    updatedAt: '2026-10-09T01:00:00.000Z',
  };
}
function expectSingleOwnerRead(
  fetcher: { mock: { calls: Parameters<typeof globalThis.fetch>[] } },
  selected = selectedApprovalId,
) {
  expect(fetcher.mock.calls).toHaveLength(1);
  const [url, init] = fetcher.mock.calls[0]!;
  const urn = `urn:openpc:resource:${selected}`;
  expect(url).toBe(`${runtime.publicApiUrl}/api/v1/approval-requests/${encodeURIComponent(urn)}`);
  expect(init?.method ?? 'GET').toBe('GET');
  expect(init?.body).toBeUndefined();
  expect(init?.cache).toBe('no-store');
  expect(init?.signal).toBeDefined();
  const headers = new Headers(init?.headers);
  expect(headers.get('cookie')).toBe(`__Host-openpc_session=${selectedContext.sessionToken}`);
  expect(headers.get('openpc-api-version')).toBe('1');
  expect(headers.get('openpc-participant-id')).toBe(
    `urn:openpc:participant:${selectedContext.participantId}`,
  );
  expect(headers.get('openpc-privacy-domain-id')).toBe(
    `urn:openpc:privacy-domain:${selectedContext.privacyDomainId}`,
  );
  expect(headers.get('origin')).toBe('https://owner.example.test');
  expect(headers.get('x-request-id')).toMatch(uuidV7);
  expect(headers.get('x-correlation-id')).toMatch(uuidV7);
  expect(headers.get('authorization')).toBeNull();
  expect(headers.get('x-csrf-token')).toBeNull();
  expect(headers.get('idempotency-key')).toBeNull();
}
async function expectRedactedProblem(
  result: Awaited<ReturnType<typeof approval>>,
  code: 'PC-INTEGRATION-5001' | 'PC-AUTH-0005' = 'PC-INTEGRATION-5001',
) {
  expect(result).toBeInstanceOf(Response);
  if (!(result instanceof Response)) throw new Error('Expected a public problem response.');
  const unavailable = code === 'PC-INTEGRATION-5001';
  expect(result.status).toBe(unavailable ? 503 : 404);
  expect(result.headers.get('content-type')).toBe('application/problem+json');
  expect(result.headers.get('cache-control')).toBe('no-store');
  expect(result.headers.get('x-request-id')).toBe(requestId);
  expect(result.headers.get('x-correlation-id')).toBe(correlationId);
  expect(result.headers.get('set-cookie')).toBeNull();
  const text = await result.text();
  expect(text).not.toContain(privateMarker);
  expect(text).not.toContain(selectedContext.sessionToken);
  expect(JSON.parse(text)).toEqual({
    type: `https://errors.openpc.local/${unavailable ? 'unavailable' : 'hidden-or-not-found'}`,
    code,
    status: unavailable ? 503 : 404,
    title: 'The requested process is unavailable.',
    traceId: requestId,
    truthState: unavailable ? 'UNAVAILABLE' : 'DENIED',
    retryable: unavailable,
  });
}
afterEach(() => {
  vi.restoreAllMocks();
});

it.each(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED'])(
  'reads the exact requested canonical approval URN in %s state without another dispatch',
  async (state) => {
    const expected = ownerApproval(selectedApprovalId, state);
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(expected));
    const request = readRequest();
    const result = await approval(runtime, selectedContext, selectedApprovalId, request);
    expect(result).toEqual(expected);
    expect(result).not.toBeInstanceOf(Response);
    expectSingleOwnerRead(fetcher);
    expect(fetcher.mock.calls[0]![1]!.signal!.aborted).toBe(false);
    expect(request.signal.aborted).toBe(false);
  },
);

it('reads a different requested ID with the owning nullable checker field unchanged', async () => {
  const selected = id(802);
  const expected = { ...ownerApproval(selected), checkerSubjectRef: null };
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(expected));
  const result = await approval(runtime, selectedContext, selected, readRequest());
  expect(result).toEqual(expected);
  expectSingleOwnerRead(fetcher, selected);
});

it.each([
  { selected: selectedApprovalId, state: 'REQUESTED' },
  { selected: id(802), state: 'APPROVED' },
])(
  'rejects another canonical approval URN with an otherwise valid $state record for $selected',
  async ({ selected, state }) => {
    const foreign = {
      ...ownerApproval(selected, state),
      approvalRequestId: `urn:openpc:resource:${id(999)}`,
    };
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(foreign));
    const result = await approval(runtime, selectedContext, selected, readRequest());
    await expectRedactedProblem(result);
    expectSingleOwnerRead(fetcher, selected);
  },
);

it.each([
  {
    name: 'unqualified UUID',
    value: { ...ownerApproval(), approvalRequestId: selectedApprovalId },
  },
  {
    name: 'another URN namespace',
    value: {
      ...ownerApproval(),
      approvalRequestId: `urn:openpc:participant:${selectedApprovalId}`,
    },
  },
  {
    name: 'noncanonical URN',
    value: { ...ownerApproval(), approvalRequestId: `URN:OPENPC:RESOURCE:${selectedApprovalId}` },
  },
  { name: 'missing ID', value: { ...ownerApproval(), approvalRequestId: undefined } },
  { name: 'null record', value: null },
  { name: 'unknown state', value: { ...ownerApproval(), state: privateMarker } },
  { name: 'unexpected private field', value: { ...ownerApproval(), detail: privateMarker } },
])('rejects an owner $name as a redacted integration failure', async ({ value }) => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(value));
  const result = await approval(runtime, selectedContext, selectedApprovalId, readRequest());
  await expectRedactedProblem(result);
  expectSingleOwnerRead(fetcher);
});

it.each(['malformed JSON', 'non-JSON content type'])(
  'redacts an otherwise successful owner response with %s',
  async (failure) => {
    const body = failure === 'malformed JSON' ? `{${privateMarker}` : privateMarker;
    const response = new Response(body, {
      status: 200,
      headers: {
        'Content-Type': failure === 'malformed JSON' ? 'application/json' : 'text/plain',
      },
    });
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(response);
    const result = await approval(runtime, selectedContext, selectedApprovalId, readRequest());
    await expectRedactedProblem(result);
    expectSingleOwnerRead(fetcher);
  },
);

it.each([
  { status: 403, code: 'PC-AUTH-0005' as const },
  { status: 503, code: 'PC-INTEGRATION-5001' as const },
])('preserves the redacted public mapping for owner HTTP $status', async ({ status, code }) => {
  const fetcher = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(
      Response.json({ ...ownerApproval(), detail: privateMarker }, { status }),
    );
  const result = await approval(runtime, selectedContext, selectedApprovalId, readRequest());
  await expectRedactedProblem(result, code);
  expectSingleOwnerRead(fetcher);
});

it('redacts an original transport rejection without retry or approval dispatch', async () => {
  const failure = new Error(privateMarker, {
    cause: { code: 'ECONNRESET', detail: privateMarker },
  });
  const fetcher = vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(failure);
  const result = await approval(runtime, selectedContext, selectedApprovalId, readRequest());
  await expectRedactedProblem(result);
  expectSingleOwnerRead(fetcher);
});

it.each(['before read', 'while pending'])(
  'preserves the original caller abort %s through the actual owner transport wrapper',
  async (when) => {
    const caller = new AbortController();
    const reason = new DOMException(privateMarker, 'AbortError');
    if (when === 'before read') caller.abort(reason);
    const request = readRequest(caller.signal);
    const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementationOnce((_url, init) => {
      const signal = init?.signal;
      if (!signal) return Promise.reject(new Error('Missing original abort propagation.'));
      if (signal.aborted) return Promise.reject(signal.reason);
      return new Promise<Response>((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    });
    const pending = approval(runtime, selectedContext, selectedApprovalId, request);
    expectSingleOwnerRead(fetcher);
    const ownerSignal = fetcher.mock.calls[0]![1]!.signal;
    expect(ownerSignal?.aborted).toBe(when === 'before read');
    if (when === 'while pending') caller.abort(reason);
    expect(request.signal.aborted).toBe(true);
    expect(request.signal.reason).toBe(reason);
    expect(ownerSignal?.aborted).toBe(true);
    expect(ownerSignal?.reason).toBe(reason);
    const result = await pending;
    await expectRedactedProblem(result);
    expectSingleOwnerRead(fetcher);
  },
);
