import type { Pool, PoolClient } from 'pg';
import { describe, expect, it, vi } from 'vitest';
import type { PublicApprovalScope } from './public-approval-store.js';
import {
  cohortDigest,
  preparePolicyActivation,
  updatePublicActivationOccurrence,
} from './public-activation-store.js';

const query = vi.hoisted(() => vi.fn());
vi.mock('./public-approval-store.js', async (original) => ({
  ...(await original<typeof import('./public-approval-store.js')>()),
  assertActionIntent: vi.fn(),
  reserveOperation: vi.fn(async () => undefined),
  completeOperation: vi.fn(async (_client, _scope, _intent, id, revision) => ({
    resourceRef: id,
    revision,
  })),
  inScope: (
    _pool: Pool,
    _scope: PublicApprovalScope,
    body: (client: PoolClient) => Promise<unknown>,
  ) => body({ query } as unknown as PoolClient),
}));
const id = (n: number) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const b = (n: string) => Buffer.from(n.repeat(64), 'hex');
const d = (n: string) => `sha256:${n.repeat(64)}`;
const scope = {
  participantId: id(101),
  privacyDomainId: id(201),
  principalId: id(111),
} as PublicApprovalScope;

function fixture(mode = 'ready') {
  const target = {
    targetId: id(301),
    state: 'ACTIVE_MATCHED',
    desiredGenerationDigest: d('9'),
    activeGenerationDigest: d('9'),
    policyGenerationDigest: d('2'),
    revision: '98',
    configurationDigest: b('3'),
    providerProfileId: id(302),
    projectionPlanId: id(303),
  };
  const current = {
    activationOccurrenceId: id(501),
    releaseBundleId: id(601),
    policyGenerationId: id(801),
    createdByPrincipalId: mode === 'foreign-maker' ? id(112) : scope.principalId,
    targetGenerationDigest: b('1'),
    exactCohortDigest: mode === 'unchanged' ? cohortDigest([target]) : b('f'),
    state: mode === 'started-state' ? 'STAGING' : 'REQUESTED',
    totalTargetCount: '1',
    revision: mode === 'stale-revision' ? '2' : '1',
  };
  const release = {
    releaseBundleId: id(601),
    releaseRevision: '2',
    policyId: id(602),
    policyVersionId: id(701),
    manifestDigest: b('1'),
    dependencyClosureDigest: b('4'),
    simulationTruthState: 'SUCCESS',
    simulationAuthorityLabel: 'SIMULATION_ONLY',
    approvalRequestId: id(610),
    factGenerationDigest: b('5'),
    artifactPayloadDigest: b('6'),
    schemaDigest: b('7'),
    simulationId: id(611),
    simulationResultDigest: b('8'),
    simulationCompletedAt: '2026-10-16T10:00:00.000Z',
    approvalDecisionDigest: b('a'),
  };
  const original = {
    targetId: mode === 'different-target' ? id(304) : id(301),
    phase: mode === 'rollback' ? 'ROLLBACK' : 'FORWARD',
    state:
      mode === 'target-started'
        ? 'STAGING'
        : mode === 'unstarted-matched'
          ? 'ACTIVE_MATCHED'
          : 'REQUESTED',
    configurationWorkId: mode === 'work' ? id(901) : null,
    runtimeGenerationId: mode === 'runtime-generation' ? id(902) : null,
    commandOperationId: mode === 'operation' ? id(903) : null,
    observedGenerationDigest: mode === 'observed' ? b('a') : null,
    activationReceiptDigest: mode === 'receipt' ? b('a') : null,
  };
  query.mockReset().mockImplementation(async (sql: string) => {
    if (sql.includes('as "activationOccurrenceId"')) return { rowCount: 1, rows: [current] };
    if (sql.includes('select release_bundle_id::text as id'))
      return { rowCount: 1, rows: [{ id: id(601) }] };
    if (sql.includes('from control.policy_release_bundle release'))
      return { rowCount: 1, rows: [release] };
    if (sql.includes('select 1 from control.runtime_target')) return { rowCount: 0, rows: [] };
    if (sql.includes('target.runtime_target_id::text as "targetId",target.state'))
      return { rowCount: 1, rows: [target] };
    if (sql.includes('command_operation_id::text as "commandOperationId"'))
      return { rowCount: 1, rows: [original] };
    if (sql.includes('select policy_activation_id from control.policy_activation'))
      return mode === 'activation'
        ? { rowCount: 1, rows: [{ policy_activation_id: id(501) }] }
        : { rowCount: 0, rows: [] };
    if (sql.includes('as reusable'))
      return { rowCount: 1, rows: [{ id: id(801), reusable: mode !== 'other-unresolved' }] };
    if (sql.includes('update control.policy_activation_occurrence_target'))
      return { rowCount: mode === 'raced-target' ? 0 : 1, rows: [] };
    if (sql.includes('update control.policy_activation_occurrence'))
      return { rowCount: 1, rows: [{ revision: '2' }] };
    if (sql.includes('select generation.state,generation.active'))
      return {
        rowCount: 1,
        rows: [
          {
            state:
              mode === 'retired-preparation'
                ? 'RETIRED'
                : mode === 'revoked-generation'
                  ? 'REVOKED'
                  : 'PREPARED',
            active: mode === 'inconsistent-generation',
          },
        ],
      };
    if (sql.includes('insert into control.policy_activation')) return { rowCount: 1, rows: [] };
    if (sql.includes("set state='PREPARED'"))
      return { rowCount: 1, rows: [{ policy_generation_id: id(801) }] };
    return { rowCount: 0, rows: [] };
  });
  return { target, current, release };
}
const refresh = () =>
  updatePublicActivationOccurrence({} as Pool, scope, id(501), '1', d('1'), {
    expectedRevision: '1',
    replacementDigest: d('1'),
  });
describe('unstarted same-policy activation cohort refresh', () => {
  it('keeps the original occurrence and generation, updating only exact unstarted target pins', async () => {
    fixture();
    await expect(refresh()).resolves.toEqual({ resourceRef: id(501), revision: '2' });
    const calls = query.mock.calls as [string, unknown[]][];
    expect(calls.some(([sql]) => /delete from control\.policy_activation/u.test(sql))).toBe(false);
    const generation = calls.find(([sql]) => sql.includes('as reusable'))!;
    expect(generation[1].at(-1)).toBe(id(501));
    expect(generation[0]).toContain('pending.activation_occurrence_id is distinct from $15');
    expect(generation[0]).toContain('occurrence.activation_occurrence_id is distinct from $15');
    expect(generation[0]).toContain("occurrence.state<>'FAILED'");
    const target = calls.find(([sql]) =>
      sql.includes('update control.policy_activation_occurrence_target'),
    )!;
    expect(target[1]).toEqual([id(101), id(201), id(501), id(301), '98', d('9'), 'REQUESTED']);
    expect(target[0]).toContain('configuration_work_id is null');
    expect(target[0]).toContain('command_operation_id is null');
  });
  it.each([
    'foreign-maker',
    'stale-revision',
    'started-state',
    'unchanged',
    'different-target',
    'rollback',
    'target-started',
    'work',
    'runtime-generation',
    'operation',
    'observed',
    'receipt',
    'activation',
    'other-unresolved',
  ])('rejects %s before mutating any staged target', async (mode) => {
    fixture(mode);
    await expect(refresh()).rejects.toMatchObject({ code: 'PC-POLICY-2003' });
    expect(
      query.mock.calls.some(([sql]) => /^\s*(?:update|insert|delete)\b/u.test(sql as string)),
    ).toBe(false);
  });
  it('refreshes an unstarted matched cohort in the same occurrence without activation', async () => {
    fixture('unstarted-matched');
    await expect(refresh()).resolves.toEqual({ resourceRef: id(501), revision: '2' });
    expect(
      query.mock.calls.some(([sql]) =>
        String(sql).includes('insert into control.policy_activation_occurrence'),
      ),
    ).toBe(false);
    const update = query.mock.calls.find(([sql]) =>
      String(sql).includes('update control.policy_activation_occurrence_target'),
    )!;
    expect(update[0]).toContain("state in ('REQUESTED','ACTIVE_MATCHED')");
    expect(update[0]).toContain('observed_generation_digest is null');
    expect(update[0]).toContain('activation_receipt_digest is null');
  });
  it('fails closed if the exact unstarted row is no longer updateable', async () => {
    fixture('raced-target');
    await expect(refresh()).rejects.toMatchObject({ code: 'PC-POLICY-2002' });
    expect(query.mock.calls.some(([sql]) => (sql as string).includes('revision=revision+1'))).toBe(
      false,
    );
  });
});

describe('fresh preparation of a retired published policy', () => {
  it('prepares only after creating the new activation and preserves historical proof/receipt rows', async () => {
    const { target, current, release } = fixture('retired-preparation');
    current.exactCohortDigest = cohortDigest([target]);
    const proof = {
      mfaChallengeId: id(950),
      assertionBindingDigest: b('c'),
      evidenceCbor: b('d'),
      evidenceDigest: b('e'),
      coseSign1: b('f'),
    };
    await preparePolicyActivation(
      { query } as unknown as PoolClient,
      scope,
      current as unknown as Parameters<typeof preparePolicyActivation>[2],
      release as unknown as Parameters<typeof preparePolicyActivation>[3],
      proof as unknown as Parameters<typeof preparePolicyActivation>[4],
    );
    const calls = query.mock.calls as [string, unknown[]][];
    const insert = calls.findIndex(([s]) => s.includes('insert into control.policy_activation\n'));
    const prepare = calls.findIndex(([s]) =>
      s.includes("update control.policy_generation generation set state='PREPARED'"),
    );
    expect(insert).toBeGreaterThan(-1);
    expect(prepare).toBeGreaterThan(insert);
    expect(calls[prepare]![1]).toEqual([
      id(101),
      id(201),
      id(801),
      id(701),
      b('1'),
      id(610),
      expect.any(Buffer),
      b('5'),
      b('6'),
      b('7'),
      b('4'),
      id(501),
      id(950),
      b('c'),
    ]);
    expect(calls[prepare]![0]).toContain("generation.state='RETIRED' and not generation.active");
    expect(calls[prepare]![0]).toContain(
      'current_activation.webauthn_assertion_binding_digest=$14',
    );
    expect(calls.some(([s]) => s.includes("set state='ACTIVE'"))).toBe(false);
  });
  it.each(['revoked-generation', 'inconsistent-generation'])(
    'rejects %s before creating a new activation',
    async (mode) => {
      const { target, current, release } = fixture(mode);
      current.exactCohortDigest = cohortDigest([target]);
      await expect(
        preparePolicyActivation(
          { query } as unknown as PoolClient,
          scope,
          current as unknown as Parameters<typeof preparePolicyActivation>[2],
          release as unknown as Parameters<typeof preparePolicyActivation>[3],
          {} as Parameters<typeof preparePolicyActivation>[4],
        ),
      ).rejects.toMatchObject({ code: 'PC-POLICY-2003' });
      expect(
        query.mock.calls.some(([s]) => /^\s*(insert|update|delete)\b/u.test(s as string)),
      ).toBe(false);
    },
  );
  it('rejects a changed cohort before creating an activation or changing retirement', async () => {
    const { current, release } = fixture();
    await expect(
      preparePolicyActivation(
        { query } as unknown as PoolClient,
        scope,
        current as unknown as Parameters<typeof preparePolicyActivation>[2],
        release as unknown as Parameters<typeof preparePolicyActivation>[3],
        {} as Parameters<typeof preparePolicyActivation>[4],
      ),
    ).rejects.toMatchObject({ code: 'PC-POLICY-2003' });
    expect(query.mock.calls.some(([s]) => /^\s*(insert|update|delete)\b/u.test(s as string))).toBe(
      false,
    );
  });
});
