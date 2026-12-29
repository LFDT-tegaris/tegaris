import { beforeEach, expect, it, vi } from 'vitest';
import { assertCurrentDeploymentEligibility } from './submission-eligibility.js';

const owner = vi.hoisted(() => ({
  predict: vi.fn(),
  context: vi.fn(),
  graph: vi.fn(),
  publications: vi.fn(),
  decode: vi.fn(),
}));
vi.mock('../core-command.js', () => ({ configurationCoreCommand: owner.predict }));
vi.mock('../../../../identity-service/src/domain/workload-policy-prediction.js', () => ({
  readWorkloadPolicyPrediction: owner.graph,
}));
vi.mock('../../../../module-registry/src/db/deployment-simulation-context.js', () => ({
  readDeploymentSimulationContext: owner.context,
}));
vi.mock('../../../../module-registry/src/db/deployment-policy-inputs.js', () => ({
  loadPolicyDeploymentInputs: owner.publications,
}));
vi.mock('../../../../module-registry/src/db/indexer-policy-inputs.js', () => ({
  loadPolicyIndexerInputs: async () => [],
}));
vi.mock('../../../../module-registry/src/db/policy-inputs.js', () => ({
  assertPolicyModuleBindings: async () => undefined,
  loadPolicyContractInputs: async () => [],
}));
vi.mock('../../../../module-registry/src/domain/policy-semantics.js', () => ({
  validatePolicySemantics: owner.decode,
}));

const context = {
  authorization: {
    participantId: 'participant',
    privacyDomainId: 'privacy',
    principalId: 'maker',
    assignmentId: 'maker-assignment',
    assignmentEpoch: '1',
  },
} as never;
const publication = { deploymentPolicyId: 'policy', definitionDigest: 'digest' };
const input = {
  intentId: 'intent',
  signedTransaction: 'private-signed-bytes',
  publicationBytes: Buffer.from(JSON.stringify(publication)),
};
const row = {
  workloadId: 'urn:openpc:workload:caller',
  principalId: 'executor',
  targetId: 'target',
  policyId: 'policy',
  semanticCbor: Buffer.from('semantic'),
  semanticDigest: Buffer.alloc(32),
  dependencyClosureDigest: Buffer.alloc(32),
  nowMs: '100',
};

beforeEach(() => {
  vi.resetAllMocks();
  owner.decode.mockReturnValue({
    digest: Buffer.alloc(32),
    document: { participantId: 'participant', privacyDomainId: 'privacy' },
  });
  owner.publications.mockResolvedValue([publication]);
  owner.graph.mockResolvedValue({
    principalId: 'executor',
    input: { credentialValidUntilNs: '200000000' },
    nextTransitionNs: 200000000n,
  });
  owner.context.mockResolvedValue({ sourceDigest: 'current-provider-source' });
  owner.predict.mockReturnValue({
    identity: 'PC-DEPLOYMENT-ELIGIBILITY-1',
    authority: 'NONE',
    outcome: 'ELIGIBLE',
  });
});

function client(current = row, clock = '101') {
  return {
    query: vi.fn(async (sql: string) =>
      sql.includes('from control.deployment_intent intent')
        ? { rowCount: 1, rows: [current] }
        : { rowCount: 1, rows: [{ nowMs: clock }] },
    ),
  };
}

it('uses the scoped executor and publication and returns no execution authority', async () => {
  const database = client();
  expect(
    await assertCurrentDeploymentEligibility(database as never, context, input),
  ).toBeUndefined();
  expect(database.query.mock.calls[0]?.[0]).toContain('intent.actor_principal_id=$4');
  expect(database.query.mock.calls[0]?.[0]).toContain('for share of intent,target,generation');
  expect(database.query.mock.calls[0]?.[0]).not.toContain('generation,version');
  expect(owner.predict).toHaveBeenCalledWith(
    'PREDICT_DEPLOYMENT_ELIGIBILITY',
    expect.objectContaining({
      actor: expect.objectContaining({
        principalId: 'maker',
        roles: [],
        workloadId: row.workloadId,
      }),
      request: expect.objectContaining({
        deploymentPolicyId: 'policy',
        runtimeTargetId: 'urn:openpc:resource:target',
      }),
    }),
  );
});

it.each(['EXPLICIT_RPC_DENY', 'INELIGIBLE'])(
  'rejects %s without returning submission authority',
  async (outcome) => {
    const log = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      owner.predict.mockReturnValue({
        identity: 'PC-DEPLOYMENT-ELIGIBILITY-1',
        authority: 'NONE',
        outcome,
      });
      await expect(
        assertCurrentDeploymentEligibility(client() as never, context, input),
      ).rejects.toThrow('PC-AUTH-0005');
      expect(String(log.mock.calls[0]?.[0])).not.toContain(input.signedTransaction);
    } finally {
      log.mockRestore();
    }
  },
);

it('rejects foreign executor, substituted publication, expiry during evaluation and changed provider source', async () => {
  owner.graph.mockResolvedValueOnce({
    principalId: 'foreign',
    input: { credentialValidUntilNs: '200000000' },
  });
  await expect(
    assertCurrentDeploymentEligibility(client() as never, context, input),
  ).rejects.toThrow('PC-AUTH-0005');
  expect(owner.predict).not.toHaveBeenCalled();
  owner.publications.mockResolvedValueOnce([{ ...publication, definitionDigest: 'substitute' }]);
  await expect(
    assertCurrentDeploymentEligibility(client() as never, context, input),
  ).rejects.toThrow('PC-AUTH-0005');
  await expect(
    assertCurrentDeploymentEligibility(client(row, '200') as never, context, input),
  ).rejects.toThrow('PC-AUTH-0005');
  owner.context
    .mockResolvedValueOnce({ sourceDigest: 'old' })
    .mockResolvedValueOnce({ sourceDigest: 'new' });
  await expect(
    assertCurrentDeploymentEligibility(client() as never, context, input),
  ).rejects.toThrow('PC-AUTH-0005');
});
