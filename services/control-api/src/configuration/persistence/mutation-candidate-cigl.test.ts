import type { Pool } from 'pg';
import { beforeEach, expect, it, vi } from 'vitest';
import { ConfigurationRepositoryError } from './types.js';
import { stageMutationCandidate, type MutationCandidateContext } from './mutation-candidate.js';

const mocks = vi.hoisted(() => ({ fence: vi.fn(), preflight: vi.fn(), stage: vi.fn() }));
vi.mock('../../../../identity-service/src/db/authority-fence.js', async (original) => ({
  ...(await original<typeof import('../../../../identity-service/src/db/authority-fence.js')>()),
  fenceBoundAuthorities: mocks.fence,
}));
vi.mock('../../../../identity-service/src/db/mutation-candidate-store.js', async (original) => ({
  ...(await original<
    typeof import('../../../../identity-service/src/db/mutation-candidate-store.js')
  >()),
  stageMutationCandidateInTransaction: mocks.stage,
}));
vi.mock('../cigl/policy-renewal-preflight.js', () => ({
  preflightCiglPolicyRenewal: mocks.preflight,
}));
const id = (n: number) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const digest = `sha256:${'ab'.repeat(32)}`;
const candidate = {
  actionIntentId: 'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1',
  actionIntentDigest: digest,
  reason: 'Review the exact non-authorizing renewal proposal.',
  targetRef: 'urn:openpc:resource:' + id(301),
  expectedRevision: '1',
  expectedGenerationDigest: digest,
  participantEpoch: '8',
  profiles: [
    {
      profileId: 'urn:openpc:resource:' + id(601),
      profileRevision: '4',
      profileDigest: digest,
      compilationArtifactDigest: digest,
      grantSourcesDigest: digest,
    },
  ],
  policyRenewal: {
    activationOccurrenceRef: 'urn:openpc:resource:' + id(701),
    expectedRevision: '1',
    policyGenerationDigest: digest,
  },
};
// Mock transport authority only; these fixtures do not issue a business grant.
const context = {
  authorization: { principalId: id(111), sessionId: id(501) },
  participantId: id(101),
  privacyDomainId: id(201),
  actionIntentId: candidate.actionIntentId,
  actionIntentDigest: digest,
  catalogOperationId: 'CFG-OP-ACTIVATE-CIGL-PROFILES',
  resourceType: 'runtime-target',
  operationClass: 'ACTIVATE',
  resourceId: id(301),
  serverGeneratedResourceId: false,
  expectedRevision: '1',
  idempotencyKey: 'original-renewal-proposal',
  candidateDigest: digest,
  candidate,
} as MutationCandidateContext;
const query = vi.fn(async () => ({ rows: [], rowCount: 0 })),
  release = vi.fn(),
  pool = { connect: vi.fn(async () => ({ query, release })) } as unknown as Pool;
beforeEach(() => {
  vi.clearAllMocks();
  mocks.stage.mockResolvedValue(context.resourceId);
  mocks.preflight.mockResolvedValue(undefined);
  mocks.fence.mockResolvedValue({});
});

it('rejects incompatible renewal before candidate insertion and approval production', async () => {
  mocks.preflight.mockRejectedValue(
    new ConfigurationRepositoryError('PC-DATA-6001', undefined, 'CIGL_POLICY_RENEWAL_INCOMPATIBLE'),
  );
  await expect(stageMutationCandidate(pool, context)).rejects.toMatchObject({
    diagnosticBoundary: 'CIGL_POLICY_RENEWAL_INCOMPATIBLE',
  });
  expect(mocks.stage).not.toHaveBeenCalled();
  expect(query).toHaveBeenCalledWith('rollback');
  expect(query).not.toHaveBeenCalledWith('commit');
  expect(mocks.fence).toHaveBeenCalledWith(expect.anything(), context.participantId, [
    expect.objectContaining({
      resourceId: context.resourceId,
      actionIntentId: context.actionIntentId,
    }),
  ]);
  expect(release).toHaveBeenCalledOnce();
});
it('fences current authority, compares sources, then uses the unchanged candidate owner', async () => {
  expect(await stageMutationCandidate(pool, context)).toBe(context.resourceId);
  expect(mocks.fence.mock.invocationCallOrder[0]!).toBeLessThan(
    mocks.preflight.mock.invocationCallOrder[0]!,
  );
  expect(mocks.preflight.mock.invocationCallOrder[0]!).toBeLessThan(
    mocks.stage.mock.invocationCallOrder[0]!,
  );
  expect(mocks.stage).toHaveBeenCalledWith(expect.anything(), context);
  expect(query).toHaveBeenCalledWith('commit');
});
it('preserves unrelated proposals and ordinary CIGL selection without policy renewal', async () => {
  await stageMutationCandidate(pool, {
    ...context,
    catalogOperationId: 'CFG-OP-UPDATE-RUNTIME-TARGET',
  });
  const selection = { ...candidate, policyRenewal: undefined };
  await stageMutationCandidate(pool, { ...context, candidate: selection });
  expect(mocks.preflight).not.toHaveBeenCalled();
  expect(mocks.fence).not.toHaveBeenCalled();
  expect(mocks.stage).toHaveBeenCalledTimes(2);
});

it('revalidates the same original after a confirmed lifecycle try-lock BUSY rollback', async () => {
  mocks.preflight
    .mockRejectedValueOnce({
      code: 'P0001',
      message: 'PC-DATA-6007',
      where:
        'PL/pgSQL function openpc.runtime_artifact_new_use_allowed(uuid,uuid,bytea) line 19 at RAISE',
    })
    .mockResolvedValue(undefined);
  expect(await stageMutationCandidate(pool, context)).toBe(context.resourceId);
  expect(mocks.fence).toHaveBeenCalledTimes(2);
  expect(mocks.preflight).toHaveBeenCalledTimes(2);
  expect(mocks.stage).toHaveBeenCalledOnce();
  expect(query).toHaveBeenCalledWith('rollback');
  expect(release).toHaveBeenCalledWith(false);
});
it.each(['other-owner', 'unknown', 'rollback-lost'] as const)(
  'does not retry %s as a known lifecycle BUSY',
  async (mode) => {
    const error = {
      code: 'P0001',
      message: 'PC-DATA-6007',
      where:
        mode === 'other-owner'
          ? 'PL/pgSQL function another_owner() line 19 at RAISE'
          : 'PL/pgSQL function openpc.runtime_artifact_new_use_allowed(uuid,uuid,bytea) line 19 at RAISE',
    };
    if (mode === 'unknown') error.message = 'PC-AUTH-0005';
    if (mode === 'rollback-lost')
      query
        .mockImplementationOnce(async () => ({ rows: [], rowCount: 0 }))
        .mockImplementationOnce(async () => ({ rows: [], rowCount: 0 }))
        .mockImplementationOnce(async () => ({ rows: [], rowCount: 0 }))
        .mockRejectedValueOnce(new Error('connection lost'));
    mocks.preflight.mockRejectedValueOnce(error);
    await expect(stageMutationCandidate(pool, context)).rejects.toBe(error);
    expect(mocks.preflight).toHaveBeenCalledOnce();
    expect(mocks.stage).not.toHaveBeenCalled();
    if (mode === 'rollback-lost') expect(release).toHaveBeenCalledWith(true);
  },
);
