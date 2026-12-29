import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  authenticated,
  identityCsrf,
  localRuntimeConfig,
  type IdentitySession,
} from './local-runtime';
import { digest, participantAction } from './local-governance-api';
import {
  mutateWorkloadWorkbench,
  readWorkloadWorkbench,
  type RenewalPolicyWorkflowView,
} from './local-workload-workbench';
import { discoveryCertificateRecoveryReceiptView } from '../../../../../../services/identity-service/src/contracts/discovery-certificate-recovery';
import { trustFixture } from '../../../../../../services/identity-service/src/domain/discovery-certificate-recovery.test-fixture';
import {
  workloadRenewalPolicyDefinitionDigest,
  workloadRenewalPolicyRecordSchema,
} from '../../../../../../services/identity-service/src/contracts/workload-renewal-policy';

vi.mock('./local-runtime', async (original) => ({
  ...(await original<typeof import('./local-runtime')>()),
  authenticated: vi.fn(),
  identityCsrf: vi.fn(),
  localRuntimeConfig: vi.fn(),
}));

const id = (n: string) => `018f0000-0000-7000-8000-${n.padStart(12, '0')}`;
const actor: IdentitySession = {
  sessionId: id('701'),
  sessionToken: 'test-session',
  principalId: id('111'),
  participantId: id('101'),
  privacyDomainId: id('201'),
  contextEpoch: '2',
  contextMode: 'PARTICIPANT',
  role: 'operator',
  stepUpVerifiedAt: null,
};
const candidate = {
  credentialId: id('192'),
  participantId: actor.participantId,
  principalId: id('190'),
  workloadId: `urn:openpc:workload:${id('191')}`,
  publicKeySpkiDer: 'cHVibGljLWtleQ==',
};
function renewalPolicyRecord() {
  const definition = {
    version: 1 as const,
    policyId: id('901'),
    participantId: actor.participantId,
    privacyDomainId: id('201'),
    principalId: candidate.principalId,
    workloadId: candidate.workloadId,
    issuerProfileDigest: `sha256:${'1'.repeat(64)}`,
    providerQualificationDigest: `sha256:${'2'.repeat(64)}`,
    attestationProfileDigest: `sha256:${'3'.repeat(64)}`,
    managedAttestorScopeDigest: `sha256:${'4'.repeat(64)}`,
    maximumInstances: 10,
    maximumEnrollmentsPerMinute: 4,
    certificateLifetimeSeconds: 86400,
    recoveryReserveSeconds: 3600,
    maximumOverlapSeconds: 300,
    validFrom: '2026-10-08T00:00:00.000Z',
    validUntil: '2026-10-10T00:00:00.000Z',
  };
  return workloadRenewalPolicyRecordSchema.parse({
    policyId: definition.policyId,
    revision: '2',
    state: 'ACTIVE',
    definition,
    definitionDigest: workloadRenewalPolicyDefinitionDigest(definition),
    governanceOperationId: id('902'),
    runtimePermission: 'NONE',
  });
}
const candidateDigest = digest(candidate);
const approvalId = id('801');
const approval = {
  approvalRequestId: `urn:openpc:resource:${approvalId}`,
  actionIntentId: participantAction.id,
  candidateDigest,
  state: 'APPROVED',
  makerSubjectRef: `urn:openpc:resource:${actor.principalId}`,
  checkerSubjectRef: `urn:openpc:resource:${id('112')}`,
  revision: '2',
  createdAt: '2026-10-08T00:00:00.000Z',
  updatedAt: '2026-10-08T00:00:00.000Z',
};
const proposal = {
  candidateDigest,
  resourceId: candidate.credentialId,
  makerPrincipalId: actor.principalId,
  catalogOperationId: 'ID-OP-WORKLOAD-ISSUE',
  expectedRevision: '0',
  state: 'CONSUMED',
  operationId: id('850'),
  expiresAt: '2026-10-08T00:15:00.000Z',
  candidate,
  approval: { approvalRequestId: approvalId, reason: 'Authorize this workload certificate.' },
};
function request(query: string) {
  return new NextRequest(`http://localhost/api/v1/ui/workload-workbench?${query}`);
}
function owners(detail: unknown = proposal, current: unknown = approval) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    const path = new URL(String(url)).pathname;
    if (path.includes('/workload-proposals/')) return Response.json(detail);
    if (path.includes('/approval-requests/')) return Response.json(current);
    throw new Error('Unexpected owner or catalogue read');
  });
}
beforeEach(() => {
  vi.mocked(authenticated).mockReset().mockResolvedValue(actor);
  vi.mocked(identityCsrf).mockReset().mockResolvedValue('test-csrf');
  vi.mocked(localRuntimeConfig).mockResolvedValue({
    publicApiUrl: 'http://gateway:8080',
    identityUrl: 'http://identity:3001',
    factUrl: 'http://fact:8081',
    policyUrl: 'http://policy:3002',
    oidcAuthorizationUrl: 'http://oidc/authorize',
    identityToken: 'test',
    factToken: 'test',
    policyToken: 'test',
    cookieKey: Buffer.alloc(32),
  });
});
afterEach(() => vi.restoreAllMocks());

it.each(['PROPOSED', 'CONSUMED'])(
  'reads exact %s original without catalogue discovery or a mutation',
  async (state) => {
    const fetcher = owners({
      ...proposal,
      state,
      operationId: state === 'CONSUMED' ? id('850') : null,
    });
    const response = await readWorkloadWorkbench(
      request(`originalApprovalRequestId=${approvalId}`),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const body = await response.json();
    expect(body.approvals[0].proposal).toMatchObject({ state, candidateDigest });
    expect(body.restoredReview).toBeUndefined();
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(fetcher.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(
      true,
    );
    expect(new URL(String(fetcher.mock.calls[1]![0])).searchParams.get('approvalRequestId')).toBe(
      approvalId,
    );
    expect(authenticated).toHaveBeenCalledTimes(2);
  },
);

it('recovers a lost approval response by exact digest and revision, retaining the original approval', async () => {
  const fetcher = owners();
  const response = await readWorkloadWorkbench(
    request(new URLSearchParams({ candidateDigest, expectedRevision: '0' }).toString()),
  );
  expect(response.status).toBe(200);
  expect((await response.json()).approvals[0].approvalRequestId).toBe(approval.approvalRequestId);
  const first = new URL(String(fetcher.mock.calls[0]![0]));
  expect(first.searchParams.get('makerPrincipalId')).toBe(actor.principalId);
  expect(first.searchParams.get('expectedRevision')).toBe('0');
  expect(fetcher.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
});

it('reports a staged proposal without approval as PRESENT, never as no-effect or success', async () => {
  const staged = { ...proposal, approval: undefined };
  const fetcher = owners({ ...staged, state: 'PROPOSED', operationId: null });
  const response = await readWorkloadWorkbench(
    request(new URLSearchParams({ candidateDigest, expectedRevision: '0' }).toString()),
  );
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject({ approvals: [], preapprovalState: 'PRESENT' });
  expect(fetcher).toHaveBeenCalledOnce();
});

it.each([401, 403, 404, 503])('keeps an exact original owner denial %s opaque', async (status) => {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('PRIVATE_OWNER_DETAIL', { status }));
  const response = await readWorkloadWorkbench(request(`originalApprovalRequestId=${approvalId}`));
  expect(response.ok).toBe(false);
  expect(await response.text()).not.toContain('PRIVATE_OWNER_DETAIL');
});

it.each([
  'foreign actor',
  'wrong approval',
  'wrong maker',
  'wrong digest',
  'wrong revision',
  'wrong resource',
])('rejects %s rather than releasing another original', async (defect) => {
  const detail = structuredClone(proposal),
    current = structuredClone(approval);
  if (defect === 'foreign actor') current.makerSubjectRef = `urn:openpc:resource:${id('999')}`;
  if (defect === 'wrong approval') current.approvalRequestId = `urn:openpc:resource:${id('999')}`;
  if (defect === 'wrong maker') detail.makerPrincipalId = id('999');
  if (defect === 'wrong digest') detail.candidateDigest = `sha256:${'f'.repeat(64)}`;
  if (defect === 'wrong revision') detail.expectedRevision = '1';
  if (defect === 'wrong resource') detail.resourceId = id('999');
  const fetcher = owners(detail, current);
  const selector =
    defect === 'wrong revision'
      ? new URLSearchParams({ candidateDigest, expectedRevision: '0' }).toString()
      : `originalApprovalRequestId=${approvalId}`;
  expect((await readWorkloadWorkbench(request(selector))).ok).toBe(false);
  expect(fetcher.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
});

it.each(['session', 'privacy', 'logout'])(
  'withholds a completed original after %s changes during its read',
  async (change) => {
    owners();
    vi.mocked(authenticated)
      .mockResolvedValueOnce(actor)
      .mockResolvedValueOnce(
        change === 'logout'
          ? undefined
          : {
              ...actor,
              ...(change === 'session' ? { sessionId: id('702') } : { privacyDomainId: id('202') }),
            },
      );
    const response = await readWorkloadWorkbench(
      request(`originalApprovalRequestId=${approvalId}`),
    );
    expect(response.ok).toBe(false);
    expect(await response.text()).not.toContain(candidateDigest);
  },
);

it('permits authenticated checker readback in a new session without resealing maker authority', async () => {
  vi.mocked(authenticated).mockResolvedValue({
    ...actor,
    sessionId: id('702'),
    principalId: id('112'),
  });
  owners();
  const response = await readWorkloadWorkbench(request(`originalApprovalRequestId=${approvalId}`));
  expect(response.status).toBe(200);
  const body = await response.json();
  expect(body.actor.sessionId).toBe(id('702'));
  expect(body.approvals[0].proposal.operationId).toBe(id('850'));
  expect(body.restoredReview).toBeUndefined();
});

it.each([
  `originalApprovalRequestId=${approvalId}&credentialId=${candidate.credentialId}`,
  `originalApprovalRequestId=${approvalId}&cursor=next`,
  `originalApprovalRequestId=${approvalId}&originalApprovalRequestId=${id('802')}`,
  `candidateDigest=${candidateDigest}`,
  'expectedRevision=0',
  `originalApprovalRequestId=${approvalId}&candidateDigest=${candidateDigest}&expectedRevision=0`,
])('rejects ambiguous/incomplete selectors %s before an owner request', async (query) => {
  const fetcher = owners();
  expect((await readWorkloadWorkbench(request(query))).status).toBe(400);
  expect(fetcher).not.toHaveBeenCalled();
});

function discoveryReadback() {
  const source = trustFixture();
  const intent = {
    ...source.intent,
    validFrom: new Date(Date.now() - 1000).toISOString(),
    validUntil: new Date(Date.now() + 600000).toISOString(),
  };
  const session: IdentitySession = {
    ...actor,
    participantId: source.source.enrollment.participantId,
    principalId: intent.administrators[0].principalId,
    contextMode: 'PLATFORM',
    privacyDomainId: undefined,
  };
  const receipt = discoveryCertificateRecoveryReceiptView.parse({
    actors: {
      executorPrincipalId: source.source.enrollment.recoveryPrincipal.principalId,
      custodianPrincipalIds: source.source.enrollment.custodians.map((value) => value.principalId),
      administratorPrincipalIds: intent.administrators.map((value) => value.principalId),
    },
    recoveryId: intent.recoveryId,
    enrollmentId: intent.enrollmentId,
    intent,
    intentDigest: digest(intent),
    state: 'ACTIVE',
    revision: '4',
    assurance: source.source.enrollment.assurance,
    authority: 'DISCOVERY_CERTIFICATE_REPLACEMENT_ONLY',
    proofs: [],
    activation: {
      recoveryId: intent.recoveryId,
      enrollmentId: intent.enrollmentId,
      operationId: id('930'),
      state: 'ACTIVE',
      authority: 'DISCOVERY_CERTIFICATE_REPLACEMENT_ONLY',
      assurance: source.source.enrollment.assurance,
      activatedAt: intent.validFrom,
      expiresAt: intent.validUntil,
      intentDigest: digest(intent),
      bindings: intent.administrators.map((value, index) => ({
        principalId: value.principalId,
        principalEpoch: value.principalEpoch,
        envelopeId: id(String(931 + index)),
        assignmentId: id(String(933 + index)),
      })),
    },
  });
  const certificate = {
    credentialId: intent.certificateRecovery.successorCredentialId,
    participantId: session.participantId,
    principalId: intent.certificateRecovery.workloadPrincipalId,
    workloadId: `urn:openpc:workload:${id('991')}`,
    state: 'ACTIVE',
    workloadEpoch: '3',
    revision: '2',
    certificateDer: null,
    keyId: intent.certificateRecovery.successorPublicKeyDigest,
    certificateFingerprint: `sha256:${'c'.repeat(64)}`,
    uriSan: `urn:openpc:participant:${session.participantId}:workload:${id('991')}`,
    issuer: 'test-issuer',
    notBefore: intent.validFrom,
    notAfter: intent.validUntil,
    rotateAt: intent.validFrom,
    replacedCredentialId: intent.certificateRecovery.predecessorCredentialId,
  };
  const completed = discoveryCertificateRecoveryReceiptView.parse({
    ...receipt,
    state: 'COMPLETED',
    authority: 'NONE',
    completion: {
      issuanceId: id('951'),
      operationId: id('952'),
      predecessorCredentialId: certificate.replacedCredentialId,
      successorCredentialId: certificate.credentialId,
      certificateFingerprint: certificate.certificateFingerprint,
    },
  });
  const query = new URLSearchParams({
    recoveryEnrollmentId: intent.enrollmentId,
    recoveryId: intent.recoveryId,
    privacyDomainId: source.source.enrollment.privacyDomainId,
  });
  return {
    session,
    receipt,
    completed,
    certificate,
    request: new NextRequest(`http://localhost/api/v1/ui/workload-workbench?${query}`, {
      headers: { host: 'localhost' },
    }),
  };
}

it.each(['ABSENT', 'COMPLETED'])(
  'returns exact Discovery %s readback for the unchanged Platform actor',
  async (state) => {
    const value = discoveryReadback();
    vi.mocked(authenticated).mockResolvedValue(value.session);
    const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (String(url).includes('/discovery-certificate-recovery/'))
        return Response.json(state === 'COMPLETED' ? value.completed : value.receipt);
      if (String(url).includes('/workloads/')) return Response.json(value.certificate);
      if (String(url).includes('/workload-proposals/'))
        return Response.json({ preapprovalState: 'ABSENT' });
      throw new Error('Unexpected Discovery owner read');
    });
    const response = await readWorkloadWorkbench(value.request);
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.json()).toMatchObject(
      state === 'COMPLETED'
        ? { truthState: 'SUCCESS', readback: value.certificate }
        : {
            preapprovalState: 'ABSENT',
            actor: { privacyDomainId: value.request.nextUrl.searchParams.get('privacyDomainId') },
          },
    );
    expect(authenticated).toHaveBeenCalledTimes(2);
    expect(fetcher).toHaveBeenCalledTimes(2);
    const writes = fetcher.mock.calls.filter(([, init]) => init?.method === 'POST');
    expect(writes).toHaveLength(1);
    expect(JSON.parse(String(writes[0]![1]!.body)).command).toEqual({
      kind: 'READ',
      recoveryId: value.receipt.recoveryId,
    });
  },
);

it.each(['session', 'principal', 'participant', 'mode', 'privacy', 'epoch', 'logout'])(
  'withholds delayed completed Discovery readback after the current %s changes',
  async (change) => {
    const value = discoveryReadback();
    vi.mocked(authenticated).mockResolvedValue(value.session);
    let release!: () => void;
    let entered!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const reading = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (String(url).includes('/discovery-certificate-recovery/'))
        return Response.json(value.completed);
      if (String(url).includes('/workloads/')) {
        entered();
        await held;
        return Response.json(value.certificate);
      }
      throw new Error('Unexpected Discovery owner read');
    });
    const pending = readWorkloadWorkbench(value.request);
    await reading;
    const changes: Record<string, Partial<IdentitySession>> = {
      session: { sessionId: id('999') },
      principal: { principalId: id('999') },
      participant: { participantId: id('999') },
      mode: { contextMode: 'PARTICIPANT' },
      privacy: { privacyDomainId: id('999') },
      epoch: { contextEpoch: '999' },
    };
    vi.mocked(authenticated).mockResolvedValue(
      change === 'logout' ? undefined : { ...value.session, ...changes[change] },
    );
    release();
    const response = await pending;
    expect(response.ok).toBe(false);
    const text = await response.text();
    expect(text).not.toContain(value.certificate.credentialId);
    expect(text).not.toContain(value.certificate.certificateFingerprint);
    expect(text).not.toContain(value.completed.completion!.operationId);
    expect(fetcher).toHaveBeenCalledTimes(2);
  },
);

it.each(['ABSENT', 'PRESENT', 'DIRECT_CERTIFICATE'])(
  'withholds Discovery %s readback after its final owner read changes the context',
  async (state) => {
    const value = discoveryReadback();
    vi.mocked(authenticated).mockResolvedValue(value.session);
    if (state === 'DIRECT_CERTIFICATE')
      value.request.nextUrl.searchParams.set('credentialId', value.certificate.credentialId);
    const binding = value.receipt.intent.certificateRecovery;
    const rotation = {
      replacedCredentialId: binding.predecessorCredentialId,
      credentialId: binding.successorCredentialId,
      publicKeySpkiDer: binding.successorPublicKeySpkiDer,
    };
    const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (String(url).includes('/discovery-certificate-recovery/'))
        return Response.json(value.receipt);
      vi.mocked(authenticated).mockResolvedValue({ ...value.session, contextEpoch: '999' });
      if (String(url).includes('/workloads/')) return Response.json(value.certificate);
      if (String(url).includes('/workload-proposals/'))
        return Response.json(
          state === 'PRESENT'
            ? {
                preapprovalState: 'PRESENT',
                proposal: {
                  candidateDigest: digest(rotation),
                  resourceId: binding.predecessorCredentialId,
                  makerPrincipalId: value.session.principalId,
                  catalogOperationId: 'ID-OP-WORKLOAD-ROTATE',
                  expectedRevision: binding.predecessorRevision,
                  state: 'PROPOSED',
                  operationId: null,
                  expiresAt: value.receipt.intent.validUntil,
                  candidate: rotation,
                },
              }
            : { preapprovalState: 'ABSENT' },
        );
      throw new Error('Unexpected Discovery owner read');
    });
    const response = await readWorkloadWorkbench(value.request);
    expect(response.ok).toBe(false);
    const text = await response.text();
    expect(text).not.toContain(value.certificate.credentialId);
    expect(text).not.toContain('preapprovalState');
    expect(authenticated).toHaveBeenCalledTimes(2);
    expect(fetcher).toHaveBeenCalledTimes(2);
  },
);

it.each(['receipt enrollment', 'receipt recovery', 'intent enrollment', 'intent recovery'])(
  'rejects a schema-valid different Discovery %s before reading another owner',
  async (selection) => {
    const value = discoveryReadback();
    vi.mocked(authenticated).mockResolvedValue(value.session);
    const wrong = structuredClone(value.receipt);
    if (selection === 'receipt enrollment') {
      wrong.enrollmentId = id('999');
      wrong.activation!.enrollmentId = wrong.enrollmentId;
    } else if (selection === 'receipt recovery') {
      wrong.recoveryId = id('999');
      wrong.activation!.recoveryId = wrong.recoveryId;
    } else if (selection === 'intent enrollment') wrong.intent.enrollmentId = id('999');
    else wrong.intent.recoveryId = id('999');
    wrong.intentDigest = digest(wrong.intent);
    wrong.activation!.intentDigest = wrong.intentDigest;
    discoveryCertificateRecoveryReceiptView.parse(wrong);
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(wrong));
    const response = await readWorkloadWorkbench(value.request);
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain(wrong.intentDigest);
    expect(fetcher).toHaveBeenCalledOnce();
  },
);

it.each(['ACTIVE', 'SUSPENDED', 'REVOKED'] as const)(
  'reads the actual %s renewal policy definition without dispatching governance or worker work',
  async (state) => {
    const policy = { ...renewalPolicyRecord(), state };
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(policy));
    const response = await readWorkloadWorkbench(request(`renewalPolicyId=${policy.policyId}`));
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.json()).toEqual({
      actor: {
        sessionId: actor.sessionId,
        principalId: actor.principalId,
        participantId: actor.participantId,
        privacyDomainId: actor.privacyDomainId,
        contextEpoch: actor.contextEpoch,
      },
      renewalPolicy: policy,
    });
    expect(fetcher).toHaveBeenCalledOnce();
    expect(String(fetcher.mock.calls[0]![0])).toBe(
      `http://gateway:8080/v1/identity/workload-renewal-policies/${policy.policyId}`,
    );
    expect(fetcher.mock.calls[0]![1]).toMatchObject({ cache: 'no-store' });
    expect(fetcher.mock.calls[0]![1]?.method ?? 'GET').toBe('GET');
    expect(authenticated).toHaveBeenCalledTimes(2);
    expect(identityCsrf).not.toHaveBeenCalled();
  },
);
it.each([
  'wrong policy',
  'wrong definition policy',
  'foreign Participant',
  'foreign privacy',
  'wrong digest',
  'changed definition',
  'incoherent bounds',
  'extra authority',
  'runtime permission',
  'unknown state',
  'missing operation',
  'invalid interval',
])('withholds renewal policy readback with %s', async (defect) => {
  const policy = renewalPolicyRecord();
  const invalid: Record<string, unknown> = structuredClone(policy);
  const definition = { ...policy.definition };
  invalid.definition = definition;
  if (defect === 'wrong policy') invalid.policyId = id('999');
  else if (defect === 'wrong definition policy') definition.policyId = id('999');
  else if (defect === 'foreign Participant') definition.participantId = id('999');
  else if (defect === 'foreign privacy') definition.privacyDomainId = id('999');
  else if (defect === 'wrong digest') invalid.definitionDigest = `sha256:${'f'.repeat(64)}`;
  else if (defect === 'changed definition') definition.maximumInstances = 11;
  else if (defect === 'incoherent bounds') definition.recoveryReserveSeconds = 300;
  else if (defect === 'extra authority') invalid.runtimeEligible = true;
  else if (defect === 'runtime permission') invalid.runtimePermission = 'ALLOW';
  else if (defect === 'unknown state') invalid.state = 'RENEWING';
  else if (defect === 'missing operation') delete invalid.governanceOperationId;
  else definition.validUntil = definition.validFrom;
  // A foreign owner response can be internally coherent and still belongs to another scope.
  if (['wrong definition policy', 'foreign Participant', 'foreign privacy'].includes(defect))
    invalid.definitionDigest = workloadRenewalPolicyDefinitionDigest(definition);
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(invalid));
  const response = await readWorkloadWorkbench(request(`renewalPolicyId=${policy.policyId}`));
  expect(response.ok).toBe(false);
  const body = await response.text();
  expect(body).not.toContain(policy.governanceOperationId);
  expect(body).not.toContain(policy.definition.providerQualificationDigest);
  expect(fetcher).toHaveBeenCalledOnce();
  expect(fetcher.mock.calls[0]![1]?.method ?? 'GET').toBe('GET');
  expect(identityCsrf).not.toHaveBeenCalled();
});
it.each([
  '',
  'not-a-policy',
  '018F0000-0000-7000-8000-000000000901',
  `${id('901')}&renewalPolicyId=${id('902')}`,
  `${id('901')}&lane=maker`,
  `${id('901')}&cursor=next`,
  `${id('901')}&credentialId=${id('192')}`,
  `${id('901')}&originalApprovalRequestId=${id('801')}`,
  `${id('901')}&candidateDigest=${candidateDigest}&expectedRevision=0`,
  `${id('901')}&recoveryEnrollmentId=${id('903')}&recoveryId=${id('904')}&privacyDomainId=${id('201')}`,
  `${id('901')}&unknown=1`,
])('rejects invalid or mixed renewal selector %s before owner dispatch', async (selector) => {
  const fetcher = vi.spyOn(globalThis, 'fetch');
  const response = await readWorkloadWorkbench(request(`renewalPolicyId=${selector}`));
  expect(response.status).toBe(400);
  expect(fetcher).not.toHaveBeenCalled();
  expect(identityCsrf).not.toHaveBeenCalled();
});
it.each(['session', 'principal', 'Participant', 'privacy', 'epoch', 'mode', 'logout'])(
  'withholds a completed renewal policy after raw authenticated %s changes',
  async (changed) => {
    const policy = renewalPolicyRecord();
    const current = { ...actor };
    if (changed === 'session') current.sessionId = id('702');
    else if (changed === 'principal') current.principalId = id('112');
    else if (changed === 'Participant') current.participantId = id('102');
    else if (changed === 'privacy') current.privacyDomainId = id('202');
    else if (changed === 'epoch') current.contextEpoch = '3';
    else if (changed === 'mode') current.contextMode = 'PLATFORM';
    vi.mocked(authenticated)
      .mockResolvedValueOnce(actor)
      .mockResolvedValueOnce(changed === 'logout' ? undefined : current);
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(policy));
    const response = await readWorkloadWorkbench(request(`renewalPolicyId=${policy.policyId}`));
    expect(response.ok).toBe(false);
    expect(await response.text()).not.toContain(policy.definitionDigest);
    expect(fetcher).toHaveBeenCalledOnce();
    expect(authenticated).toHaveBeenCalledTimes(2);
  },
);
it.each(['logout', 'platform', 'missing privacy'])(
  'refuses policy reads in %s context without consulting the owner',
  async (context) => {
    vi.mocked(authenticated).mockResolvedValue(
      context === 'logout'
        ? undefined
        : {
            ...actor,
            ...(context === 'platform' ? { contextMode: 'PLATFORM' as const } : {}),
            ...(context === 'missing privacy' ? { privacyDomainId: undefined } : {}),
          },
    );
    const fetcher = vi.spyOn(globalThis, 'fetch');
    expect((await readWorkloadWorkbench(request(`renewalPolicyId=${id('901')}`))).ok).toBe(false);
    expect(fetcher).not.toHaveBeenCalled();
  },
);
it.each([401, 403, 404, 503])('keeps renewal owner denial %s opaque', async (status) => {
  const fetcher = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValue(new Response('PRIVATE_RENEWAL_OWNER_DETAIL', { status }));
  const response = await readWorkloadWorkbench(request(`renewalPolicyId=${id('901')}`));
  expect(response.ok).toBe(false);
  expect(await response.text()).not.toContain('PRIVATE_RENEWAL_OWNER_DETAIL');
  expect(fetcher.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
  expect(identityCsrf).not.toHaveBeenCalled();
});
it('hides an unavailable renewal policy provider without dispatching a mutation', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('PRIVATE_TRANSPORT'));
  const response = await readWorkloadWorkbench(request(`renewalPolicyId=${id('901')}`));
  expect(response.ok).toBe(false);
  expect(await response.text()).not.toContain('PRIVATE_TRANSPORT');
  expect(fetcher.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
  expect(identityCsrf).not.toHaveBeenCalled();
});

describe('governed renewal policy owner boundaries', () => {
  let root = '';
  let env: NodeJS.ProcessEnv;
  let actual: typeof import('./local-runtime');
  let session: IdentitySession;
  let state: 'REQUESTED' | 'APPROVED';
  let consumed: boolean;
  let created: boolean;
  let prepared: RenewalPolicyWorkflowView;
  let drift: boolean;
  let transport: {
    getMockImplementation: () => typeof fetch | undefined;
    mockImplementation: (implementation: typeof fetch) => unknown;
  };
  let candidateOverride: Record<string, unknown>;
  let headOverride: Record<string, unknown>;
  let operationOverride: Record<string, unknown>;
  const cookieKey = Buffer.from('cookie'.repeat(32));
  const nativeMaker = { ...actor, sessionToken: `${actor.participantId}.${actor.sessionId}` };
  const nativeChecker = {
    ...nativeMaker,
    sessionId: id('702'),
    principalId: id('112'),
    sessionToken: `${actor.participantId}.${id('702')}`,
    role: 'viewer' as const,
  };
  const posts: { path: string; body: Record<string, unknown>; headers: Headers }[] = [];
  function input(mutation: 'CREATE' | 'REVISE' | 'SUSPEND' | 'REVOKE' = 'CREATE') {
    return {
      command: 'POLICY_PREPARE',
      mutation,
      policyId: id('901'),
      expectedRevision: mutation === 'CREATE' ? '0' : '2',
      ...(['CREATE', 'REVISE'].includes(mutation)
        ? { definition: renewalPolicyRecord().definition }
        : {}),
      reason: 'Configure bounded automatic certificate renewal.',
      checkerPrincipalId: nativeChecker.principalId,
      expectedSessionId: session.sessionId,
    };
  }
  function command(
    body: unknown,
    options: { cookie?: string; origin?: string; signal?: AbortSignal } = {},
  ) {
    return new NextRequest('http://localhost/api/v1/ui/workload-workbench', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'host': 'localhost',
        'origin': options.origin ?? 'http://localhost',
        'cookie': `openpc_local_runtime_session=${options.cookie ?? actual.encodeBffSession(session, cookieKey)}`,
      },
      body: JSON.stringify(body),
      ...(options.signal ? { signal: options.signal } : {}),
    });
  }
  function nativeApproval() {
    return { ...approval, candidateDigest: prepared.review!.candidateDigest, state };
  }
  function nativeCandidate() {
    const review = prepared.review!;
    return {
      approvalRequestId: approval.approvalRequestId,
      catalogOperationId: `ID-OP-WORKLOAD-RENEWAL-POLICY-${review.mutation}`,
      candidateDigest: review.candidateDigest,
      actionIntentId: participantAction.id,
      resourceRef: `urn:openpc:resource:${review.policyId}`,
      expectedRevision: review.body.expectedRevision,
      state: consumed ? 'CONSUMED' : state === 'APPROVED' ? 'APPROVED' : 'APPROVAL_REQUESTED',
      expiresAt: new Date(Date.now() + 300000).toISOString(),
      operationRef: consumed ? `urn:openpc:operation:${id('950')}` : null,
      runtimePermission: 'NONE',
      candidate: review.body,
      deploymentIntent: null,
      redactedFields: [],
      businessIdempotencyKey:
        session.principalId === nativeMaker.principalId
          ? `renewal-policy-${review.body.requestId}`
          : null,
      approvalUsable: state === 'APPROVED',
      makerSessionMatches: session.sessionId === nativeMaker.sessionId,
      ...candidateOverride,
    };
  }
  beforeEach(async () => {
    actual = await vi.importActual<typeof import('./local-runtime')>('./local-runtime');
    // Preserve the earlier suite's test doubles. This suite executes real cookie,
    // configuration, session validation, CSRF, sealing and response adapters.
    vi.mocked(authenticated).mockImplementation(actual.authenticated);
    vi.mocked(identityCsrf).mockImplementation(actual.identityCsrf);
    vi.mocked(localRuntimeConfig).mockImplementation(actual.localRuntimeConfig);
    env = { ...process.env };
    root = await mkdtemp(join(tmpdir(), 'workload-policy-test-'));
    for (const name of ['identity', 'fact', 'policy', 'cookie'])
      await writeFile(join(root, name), name.repeat(32));
    Object.assign(process.env, {
      OPENPC_LOCAL_RUNTIME: '1',
      OPENPC_PUBLIC_API_INTERNAL_URL: 'http://gateway:8080',
      OPENPC_IDENTITY_INTERNAL_URL: 'http://identity:3001',
      OPENPC_FACT_INTERNAL_URL: 'http://fact:8081',
      OPENPC_POLICY_INTERNAL_URL: 'http://policy:3002',
      OPENPC_OIDC_PUBLIC_AUTHORIZATION_URL: 'http://localhost/authorize',
      OPENPC_IDENTITY_INTERNAL_TOKEN_FILE: join(root, 'identity'),
      OPENPC_FACT_INTERNAL_TOKEN_FILE: join(root, 'fact'),
      OPENPC_POLICY_INTERNAL_TOKEN_FILE: join(root, 'policy'),
      OPENPC_BFF_COOKIE_KEY_FILE: join(root, 'cookie'),
    });
    session = { ...nativeMaker };
    state = 'REQUESTED';
    consumed = false;
    created = false;
    drift = false;
    candidateOverride = {};
    headOverride = {};
    operationOverride = {};
    posts.length = 0;
    transport = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      const parsedUrl = new URL(String(url)),
        path = decodeURIComponent(parsedUrl.pathname);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      if (path === '/internal/v1/local/session/validate') {
        if (body.sessionToken !== session.sessionToken) return new Response(null, { status: 401 });
        return Response.json(drift ? { ...session, contextEpoch: '999' } : session);
      }
      if (path === '/api/v1/session/csrf')
        return Response.json({ csrfToken: 'test-csrf-'.repeat(8) });
      if (init?.method === 'POST') {
        posts.push({ path, body, headers: new Headers(init.headers) });
        if (path.includes('/workload-renewal-policies/')) {
          if (path.endsWith('/proposals'))
            return Response.json({
              resourceRef: `urn:openpc:resource:${id('901')}`,
              actionIntentId: participantAction.id,
              candidateDigest: digest(body),
              expectedRevision: body.expectedRevision,
              runtimePermission: 'NONE',
            });
          consumed = true;
          return new Response(null, { status: 503 }); // Lost commit response; native original owns the result.
        }
        if (path === '/api/v1/approval-requests') {
          created = true;
          return new Response(null, { status: 503 });
        }
        if (path.endsWith('/approve')) {
          state = 'APPROVED';
          return Response.json({
            operationId: id('951'),
            resourceRef: approval.approvalRequestId,
            actionIntentId: 'ACT-POLICY_APPROVE_REQUEST-V1',
            intentDigest: `sha256:${'a'.repeat(64)}`,
            idempotencyKey: `workbench-approve-${approvalId}`,
            state: 'ACCEPTED',
            truthState: 'SUCCESS',
            revision: '1',
            createdAt: approval.createdAt,
            updatedAt: approval.updatedAt,
          });
        }
      }
      if (path === '/api/v1/approval-requests')
        return Response.json({
          items: created ? [nativeApproval()] : [],
          nextCursor: null,
          total: created ? '1' : '0',
          completeness: 'COMPLETE',
          authorizedEmpty: !created,
          snapshotRevision: '1',
        });
      if (path.endsWith('/candidate')) return Response.json(nativeCandidate());
      if (path.startsWith('/api/v1/approval-requests/')) return Response.json(nativeApproval());
      if (path === `/v1/identity/workload-renewal-policies/${id('901')}`)
        return Response.json({ ...renewalPolicyRecord(), ...headOverride });
      if (path === `/api/v1/operations/${id('950')}`)
        return Response.json({
          operationId: id('950'),
          resourceRef: `urn:openpc:resource:${id('901')}`,
          actionIntentId: participantAction.id,
          intentDigest: participantAction.digest,
          idempotencyKey: `renewal-policy-${prepared.review!.body.requestId}`,
          state: 'SUCCEEDED',
          truthState: 'SUCCESS',
          revision: '1',
          createdAt: approval.createdAt.replace('.000Z', '.000000Z'),
          updatedAt: approval.updatedAt.replace('.000Z', '.000000Z'),
          ...operationOverride,
        });
      throw new Error(`Unexpected test transport owner: ${path}`);
    });
  });
  afterEach(async () => {
    process.env = env;
    if (root) await rm(root, { recursive: true, force: true });
  });
  async function prepare(mutation: 'CREATE' | 'REVISE' | 'SUSPEND' | 'REVOKE' = 'CREATE') {
    const response = await mutateWorkloadWorkbench(command(input(mutation)));
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    prepared = (await response.json()) as RenewalPolicyWorkflowView;
    return prepared;
  }
  async function original() {
    return mutateWorkloadWorkbench(
      command({
        command: 'POLICY_READ_ORIGINAL',
        approvalRequestId: approvalId,
        ...(session.principalId === nativeMaker.principalId
          ? { reviewToken: prepared.reviewToken }
          : {}),
      }),
    );
  }
  it.each(['CREATE', 'REVISE', 'SUSPEND', 'REVOKE'] as const)(
    'preserves the exact %s body/key/revision across staging and lost commit',
    async (mutation) => {
      await prepare(mutation);
      expect(posts).toHaveLength(0);
      const staged = await mutateWorkloadWorkbench(
        command({ command: 'POLICY_SUBMIT', reviewToken: prepared.reviewToken }),
      );
      expect(staged.status).toBe(200);
      const stagedView = (await staged.json()) as RenewalPolicyWorkflowView;
      expect(stagedView.approval?.approvalRequestId).toBe(approval.approvalRequestId);
      expect(posts).toHaveLength(2);
      const body = prepared.review!.body,
        key = `renewal-policy-${body.requestId}`;
      expect(posts[0]!.body).toEqual(body);
      expect(posts[0]!.headers.get('Idempotency-Key')).toBe(key);
      expect(posts[0]!.headers.get('If-Match')).toBe(
        `"${digest({ resourceId: id('901'), revision: body.expectedRevision })}"`,
      );
      expect(posts[0]!.headers.get('OpenPC-Privacy-Domain-ID')).toBe(
        `urn:openpc:privacy-domain:${actor.privacyDomainId}`,
      );
      expect(posts[1]!.headers.get('Idempotency-Key')).toBe(`${key}-request`);
      expect(posts[1]!.body).toMatchObject({
        candidateDigest: prepared.review!.candidateDigest,
        makerSubjectRef: approval.makerSubjectRef,
        checkerSubjectRef: approval.checkerSubjectRef,
      });
      state = 'APPROVED';
      const committed = await mutateWorkloadWorkbench(
        command({
          command: 'POLICY_COMMIT',
          reviewToken: prepared.reviewToken,
          approvalRequestId: approvalId,
        }),
      );
      expect(committed.status).toBe(200);
      const result = (await committed.json()) as RenewalPolicyWorkflowView;
      expect(result.operation).toMatchObject({ operationId: id('950'), state: 'SUCCEEDED' });
      expect(result.currentPolicy?.revision).toBe('2'); // Current head is not synthesized from the operation.
      expect(posts[2]!.body).toEqual(body);
      expect(posts[2]!.headers.get('Idempotency-Key')).toBe(key);
      expect(posts[2]!.headers.get('If-Match')).toBe(posts[0]!.headers.get('If-Match'));
      const repeated = await mutateWorkloadWorkbench(
        command({
          command: 'POLICY_COMMIT',
          reviewToken: prepared.reviewToken,
          approvalRequestId: approvalId,
        }),
      );
      expect(repeated.status).toBe(200);
      expect(posts).toHaveLength(3); // Consumed reads never dispatch the mutation again.
    },
  );
  it.each(['CREATE', 'REVISE', 'SUSPEND', 'REVOKE'] as const)(
    'gives the distinct current checker the authoritative %s review and decision binding',
    async (mutation) => {
      await prepare(mutation);
      session = nativeChecker;
      const response = await original();
      expect(response.status).toBe(200);
      const view = (await response.json()) as RenewalPolicyWorkflowView;
      expect(view.review?.mutation).toBe(mutation);
      expect(view.canApprove).toBe(true);
      expect(view.reviewToken).toBeUndefined();
      expect(view.stepUp?.resourceId).toBe(approvalId);
      const approved = await mutateWorkloadWorkbench(
        command({
          command: 'POLICY_APPROVE',
          approvalRequestId: approvalId,
          candidateDigest: prepared.review!.candidateDigest,
          expectedRevision: prepared.review!.body.expectedRevision,
          approvalRevision: '2',
          mutation,
          policyId: id('901'),
        }),
      );
      expect(approved.status).toBe(200);
      expect(posts).toHaveLength(1);
      expect(posts[0]!.path).toMatch(/\/approve$/u);
      expect(posts[0]!.body.inputDigest).toBe(view.stepUp?.resourceDigest);
    },
  );
  it.each([
    ['create-positive', { expectedRevision: '1' }],
    ['leading-zero', { expectedRevision: '00' }],
    ['overflow', { expectedRevision: '18446744073709551616' }],
    ['number', { expectedRevision: 0 }],
    ['same-checker', { checkerPrincipalId: actor.principalId }],
    ['old-session', { expectedSessionId: id('999') }],
    ['extra-permission', { runtimePermission: 'ALLOW' }],
    ['bad-reason', { reason: 'e\u0301' }],
  ])('rejects %s before a native mutation', async (_name, changed) => {
    const result = await mutateWorkloadWorkbench(command({ ...input(), ...changed }));
    expect(result.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it.each([
    { participantId: id('999') },
    { privacyDomainId: id('999') },
    { policyId: id('999') },
    { maximumInstances: 1025 },
    { recoveryReserveSeconds: 300 },
    { maximumOverlapSeconds: 301 },
    { validUntil: '2026-10-07T00:00:00.000Z' },
    { issuerProfileDigest: 'unqualified' },
  ])('rejects foreign or incoherent policy definition %#', async (changed) => {
    const base = input();
    const result = await mutateWorkloadWorkbench(
      command({ ...base, definition: { ...base.definition, ...changed } }),
    );
    expect(result.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it.each(['SUSPEND', 'REVOKE'] as const)(
    'rejects %s without its exact native operation discriminator',
    async (mutation) => {
      await prepare(mutation);
      candidateOverride = { catalogOperationId: undefined };
      expect((await original()).ok).toBe(false);
      candidateOverride = {
        catalogOperationId: `ID-OP-WORKLOAD-RENEWAL-POLICY-${mutation === 'SUSPEND' ? 'REVOKE' : 'SUSPEND'}`,
      };
      expect((await original()).ok).toBe(false);
      expect(posts).toHaveLength(0);
    },
  );
  it.each([
    { candidateDigest: `sha256:${'f'.repeat(64)}` },
    { expectedRevision: '3' },
    { resourceRef: `urn:openpc:resource:${id('999')}` },
    { approvalRequestId: `urn:openpc:resource:${id('999')}` },
    { actionIntentId: 'ACT-OPERATIONS_READ_OPERATION-V1' },
    { runtimePermission: 'ALLOW' },
    { businessIdempotencyKey: 'foreign-original-key' },
  ])('rejects a conflicting native original tuple %#', async (changed) => {
    await prepare('REVISE');
    candidateOverride = changed;
    expect((await original()).ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it.each([
    { approvalUsable: false },
    { makerSessionMatches: false },
    { expiresAt: '2020-01-01T00:00:00.000Z' },
    { state: 'EXPIRED' },
  ])('denies commit without current native authority %#', async (changed) => {
    await prepare('REVISE');
    state = 'APPROVED';
    candidateOverride = changed;
    const result = await mutateWorkloadWorkbench(
      command({
        command: 'POLICY_COMMIT',
        reviewToken: prepared.reviewToken,
        approvalRequestId: approvalId,
      }),
    );
    expect(result.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it('holds a changed policy head while keeping original candidate review readable', async () => {
    await prepare('SUSPEND');
    state = 'APPROVED';
    headOverride = { revision: '3' };
    const response = await original();
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      canCommit: false,
      currentPolicy: { revision: '3' },
    });
    expect(posts).toHaveLength(0);
  });
  it('rejects a failed staging acknowledgement before creating an approval', async () => {
    await prepare();
    const owner = transport.getMockImplementation()!;
    transport.mockImplementation(async (url, init) => {
      if (String(url).endsWith('/workload-renewal-policies/proposals'))
        return Response.json({ resourceRef: `urn:openpc:resource:${id('999')}` });
      return owner(url, init);
    });
    const response = await mutateWorkloadWorkbench(
      command({ command: 'POLICY_SUBMIT', reviewToken: prepared.reviewToken }),
    );
    expect(response.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it('rejects an aborted request before staging', async () => {
    await prepare();
    const controller = new AbortController();
    controller.abort();
    const response = await mutateWorkloadWorkbench(
      command(
        { command: 'POLICY_SUBMIT', reviewToken: prepared.reviewToken },
        { signal: controller.signal },
      ),
    );
    expect(response.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it('does not let the maker approve its own policy', async () => {
    await prepare();
    const response = await mutateWorkloadWorkbench(
      command({
        command: 'POLICY_APPROVE',
        approvalRequestId: approvalId,
        candidateDigest: prepared.review!.candidateDigest,
        expectedRevision: '0',
        approvalRevision: '2',
        mutation: 'CREATE',
        policyId: id('901'),
      }),
    );
    expect(response.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it('holds a missing approval result without restaging or generating another key', async () => {
    await prepare();
    const result = await mutateWorkloadWorkbench(
      command({ command: 'POLICY_READ_ORIGINAL', reviewToken: prepared.reviewToken }),
    );
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({
      outcome: 'UNRESOLVED',
      canCommit: false,
      canApprove: false,
    });
    expect(posts).toHaveLength(0);
  });
  it('allows replacement-session historical read but denies original seal execution', async () => {
    await prepare();
    session = {
      ...nativeMaker,
      sessionId: id('799'),
      sessionToken: `${actor.participantId}.${id('799')}`,
    };
    const result = await original();
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({ canCommit: false });
    expect(
      (
        await mutateWorkloadWorkbench(
          command({ command: 'POLICY_SUBMIT', reviewToken: prepared.reviewToken }),
        )
      ).ok,
    ).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it('rejects an untrusted cookie or cross-origin command before public owner access', async () => {
    expect((await mutateWorkloadWorkbench(command(input(), { cookie: 'forged' }))).ok).toBe(false);
    expect(
      (await mutateWorkloadWorkbench(command(input(), { origin: 'https://foreign.invalid' }))).ok,
    ).toBe(false);
    expect(posts).toHaveLength(0);
    expect(transport).not.toHaveBeenCalled();
  });
  it('denies a changed raw session between original review and commit dispatch', async () => {
    await prepare('REVISE');
    state = 'APPROVED';
    const owner = transport.getMockImplementation()!;
    transport.mockImplementation(async (url, init) => {
      const result = await owner(url, init);
      if (String(url).includes('/session/csrf')) drift = true;
      return result;
    });
    const result = await mutateWorkloadWorkbench(
      command({
        command: 'POLICY_COMMIT',
        reviewToken: prepared.reviewToken,
        approvalRequestId: approvalId,
      }),
    );
    expect(result.ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
  it.each([
    { operationId: id('999') },
    { resourceRef: `urn:openpc:resource:${id('999')}` },
    { idempotencyKey: 'foreign-operation-key' },
    { intentDigest: `sha256:${'f'.repeat(64)}` },
    { createdAt: approval.createdAt },
    { updatedAt: approval.updatedAt },
  ])('denies foreign original operation readback %#', async (changed) => {
    await prepare();
    consumed = true;
    operationOverride = changed;
    expect((await original()).ok).toBe(false);
    expect(posts).toHaveLength(0);
  });
});
