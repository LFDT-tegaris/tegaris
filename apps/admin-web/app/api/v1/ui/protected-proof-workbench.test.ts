import { NextRequest } from 'next/server';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { digest } from './local-governance-api';
import {
  readProtectedProofWorkbench,
  consumeProtectedProofWorkbench,
} from './protected-proof-workbench';
import { protectedProofPreview } from './protected-proof-preview';
import { transactionCandidate } from './transaction-workbench-contract';
import type { IdentitySession, LocalConfig } from './local-runtime';
const state = vi.hoisted(() => ({ contextEpoch: '1', contextMode: 'PARTICIPANT' }));
vi.mock('./local-runtime', async (load) => ({
  ...(await load<typeof import('./local-runtime')>()),
  localRuntimeConfig: async () => ({ publicApiUrl: 'http://public-owner' }),
  authenticated: async () => ({
    sessionToken: 'session-token',
    sessionId: '018f0000-0000-7000-8000-000000000301',
    principalId: '018f0000-0000-7000-8000-000000000111',
    participantId: '018f0000-0000-7000-8000-000000000101',
    privacyDomainId: '018f0000-0000-7000-8000-000000000201',
    ...state,
  }),
}));
const id = (n: number) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const time = '2026-09-22T12:00:00.000000Z',
  ref = `urn:openpc:resource:${id(401)}`,
  hash = `sha256:${'1'.repeat(64)}`;
const source = {
  evidenceId: ref,
  occurrenceId: id(402),
  operationId: id(403),
  sourceReceiptDigest: hash,
  proofDigest: hash,
  assertionDigest: hash,
  signatureDigest: hash,
  signerKeyDigest: hash,
  occurredAt: time,
  materialType: 'IDENTITY_SIGNED_AUTHORIZATION_ASSERTION',
  evidenceClass: 'AUTHENTICATION',
  sourceFormat: 'IDENTITY_RUNTIME_ASSERTION_3002_2_13',
  occurrenceIntegrity: 'CONTROL_DATABASE_IMMUTABLE',
  proofIntegrity: 'IDENTITY_COSE_ED25519',
  finality: 'NOT_APPLICABLE',
  authorityEffect: 'NONE',
};
const disclosure = {
  version: 'OPENPC_PROTECTED_IDENTITY_PROOF_V1',
  participantId: id(101),
  privacyDomainId: id(201),
  source,
  assertionBase64: 'cHJvdGVjdGVk',
  coseSign1Base64: 'c2lnbmF0dXJl',
};
const access = {
  accessRef: ref,
  participantId: `urn:openpc:participant:${id(101)}`,
  privacyDomainId: id(201),
  object: { objectRef: ref, objectVersion: '1', objectDigest: digest(disclosure), source },
  purpose: 'Investigate authentication',
  caseReference: 'case-1',
  recipientPrincipalId: id(111),
  expiresAt: time,
  state: 'AVAILABLE',
  creationOperationId: id(404),
  consumptionOperationId: null,
  revision: '1',
  createdAt: time,
  updatedAt: time,
};
const request = (body?: unknown, query = `?accessId=${id(401)}`) =>
  new NextRequest(
    `http://localhost/api/v1/ui/protected-proof-workbench${body ? '' : query}`,
    body
      ? {
          method: 'POST',
          headers: {
            'Host': 'localhost',
            'Origin': 'http://localhost',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(body),
        }
      : {},
  );
beforeEach(() => {
  state.contextEpoch = '1';
  state.contextMode = 'PARTICIPANT';
});
afterEach(() => vi.unstubAllGlobals());
it('reads only metadata and withholds foreign, extra raw and stale-context responses', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json(access)),
  );
  const response = await readProtectedProofWorkbench(request());
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(await response.text()).not.toContain(disclosure.assertionBase64);
  for (const changed of [
    { ...access, privacyDomainId: id(202) },
    { ...access, assertionBase64: disclosure.assertionBase64 },
  ]) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json(changed)),
    );
    expect((await readProtectedProofWorkbench(request())).status).toBe(503);
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => {
      state.contextEpoch = '2';
      return Response.json(access);
    }),
  );
  expect((await readProtectedProofWorkbench(request())).status).toBe(404);
  expect(
    (
      await readProtectedProofWorkbench(
        request(undefined, `?accessId=${id(401)}&accessId=${id(401)}`),
      )
    ).status,
  ).toBe(400);
});
it('binds delivery to the displayed actor/version and verifies raw digest before returning bytes', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json(access)),
  );
  const initial = await (await readProtectedProofWorkbench(request())).json();
  const input = {
    actorKey: initial.actorKey,
    accessDigest: initial.accessDigest,
    accessId: id(401),
    requestKey: id(405),
  };
  let tamper = false,
    switched = false;
  const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.endsWith('/csrf')) return Response.json({ csrfToken: 'c'.repeat(32) });
    if (!url.endsWith('/consume')) return Response.json(access);
    const body = JSON.parse(String(init?.body));
    expect(body).toMatchObject({
      object: access.object,
      purpose: access.purpose,
      caseReference: access.caseReference,
      recipientPrincipalId: access.recipientPrincipalId,
      expiresAt: access.expiresAt,
    });
    if (switched) state.contextEpoch = '2';
    return Response.json({
      operation: {
        operationId: id(406),
        resourceRef: ref,
        actionIntentId: body.actionIntentId,
        intentDigest: body.actionIntentDigest,
        idempotencyKey: new Headers(init?.headers).get('Idempotency-Key'),
        state: 'SUCCEEDED',
        truthState: 'SUCCESS',
        revision: '2',
        createdAt: time,
        updatedAt: time,
      },
      disclosure: tamper ? { ...disclosure, assertionBase64: 'dGFtcGVy' } : disclosure,
    });
  });
  vi.stubGlobal('fetch', fetcher);
  const response = await consumeProtectedProofWorkbench(request(input));
  expect(response.status).toBe(202);
  expect((await response.json()).disclosure).toEqual(disclosure);
  tamper = true;
  expect((await consumeProtectedProofWorkbench(request(input))).status).toBe(503);
  tamper = false;
  switched = true;
  const stale = await consumeProtectedProofWorkbench(request(input));
  expect(stale.status).toBe(404);
  expect(await stale.text()).not.toContain(disclosure.assertionBase64);
  fetcher.mockClear();
  expect((await consumeProtectedProofWorkbench(request(input))).status).toBe(404);
  expect(fetcher).not.toHaveBeenCalled();
});
it('resolves the exact source and recipient before the existing high-value review, rejecting fabricated fields', async () => {
  const session = {
    participantId: id(101),
    privacyDomainId: id(201),
    principalId: id(111),
    sessionId: id(301),
    contextEpoch: '1',
    contextMode: 'PARTICIPANT',
  } as IdentitySession;
  const runtime = { publicApiUrl: 'http://public-owner' } as LocalConfig;
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json(source)),
  );
  const fields = await protectedProofPreview(
    request(),
    runtime,
    session,
    'protected-proof-retention',
    {
      evidenceId: ref,
      purpose: 'Investigation',
      caseReference: 'case-1',
      retainUntil: time,
    },
  );
  expect(fields).toMatchObject({ source });
  const candidate = transactionCandidate(
    'protected-proof-retention',
    fields as Record<string, unknown>,
    'Retain exact proof',
    id(101),
  );
  expect(candidate.operation.binding).toMatchObject({
    makerCheckerRequired: true,
    stepUpRequired: true,
  });
  expect(candidate.body.participantId).toBe(`urn:openpc:participant:${id(101)}`);
  await expect(
    protectedProofPreview(request(), runtime, session, 'protected-proof-retention', {
      evidenceId: ref,
      purpose: 'Investigation',
      caseReference: 'case-1',
      retainUntil: time,
      source,
    }),
  ).rejects.toThrow();
});
