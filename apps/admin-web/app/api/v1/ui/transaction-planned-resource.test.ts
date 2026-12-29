import { expect, it } from 'vitest';
import { transactionCandidate } from './transaction-workbench-contract';
import { digest as candidateDigest } from './local-governance-api';
import { projectApprovalCandidate } from '../../../../../../services/module-registry/src/approval-candidate-contract';

const id = '018f0000-0000-7000-8000-000000000301';
const digest = `sha256:${'11'.repeat(32)}`;
const zero = `0x${'00'.repeat(32)}`;
const definition = {
  schemaVersion: '1.0.0',
  profileId: 'reference:planned',
  profileVersion: '1.0.0',
  assuranceLevel: 'A0',
  creationEvidence: 'COMPLETE_SINGLE_CREATION_CALL_AND_OPCODE_V1',
  chainId: '1',
  networkId: 'ethereum',
  genesisDigest: digest,
  abiArtifactId: `urn:openpc:resource:${id}`,
  artifact: {
    mode: 'EXACT_INIT_CODE',
    initCode: '0x6000',
    runtimeCodeHash: `0x${'22'.repeat(32)}`,
  },
  route: { mechanism: 'TRANSACTION_CREATE' },
  allowedSenders: [`0x${'33'.repeat(20)}`],
  requiredRoles: ['role:deployer'],
  approvalRequirement: 'NONE',
  webauthnRequired: false,
  expiresAt: '2030-01-01T00:00:00.000Z',
  transactionPolicy: {
    version: 1,
    allowedTransactionTypes: [2],
    maximumValue: zero,
    maximumGasLimit: '1000000',
    maximumFeePerGas: `0x${'00'.repeat(31)}ff`,
    maximumPriorityFeePerGas: zero,
    maximumRawTransactionBytes: 131072,
    maximumCalldataBytes: 32768,
    maximumAccessListAddresses: 128,
    maximumAccessListStorageKeys: 1024,
  },
};
const cases = [
  [
    'cigl-settings',
    {
      definition: {
        schemaVersion: '1.0',
        scope: { kind: 'ALL_CHAINS' },
        mode: 'HYBRID_STRICT',
        enforcement: {
          ethCall: true,
          ethEstimateGas: true,
          prepareWrite: true,
          rawSubmission: true,
          deploymentConstructors: true,
          runtimeTraceForWrites: true,
          reviewedSchemaSubset: true,
          failClosed: true,
          rejectExternalStateOverrides: true,
        },
        traceLimits: {
          maxDepth: 128,
          maxFrames: 2048,
          maxResponseBytes: 20_000_000,
          timeoutMs: 30_000,
        },
        traceProvider: 'DEBUG_TRACE_CALL',
        readinessScope: 'METHOD',
        schemaFallbackEnabled: false,
        precompileAllowlist: [],
        systemContractAllowlist: [],
        postMine: { enabled: false, freezeOnDivergence: false },
      },
    },
  ],
  [
    'contract-abi',
    {
      abiSource: JSON.stringify([
        {
          type: 'function',
          name: 'value',
          inputs: [],
          outputs: [{ type: 'uint256' }],
          stateMutability: 'view',
        },
      ]),
      source: 'LOCAL_FIXTURE',
      locator: 'fixture:planned-abi',
      retrievedAt: '2026-10-17T00:00:00.000Z',
    },
  ],
  ['contract-asset', { logicalName: 'planned-contract', displayName: 'Planned contract' }],
  ['deployment-policy', { definition }],
  [
    'deployment-intent',
    {
      deploymentPolicyId: `urn:openpc:resource:${id}`,
      runtimeTargetId: `urn:openpc:resource:${id}`,
      walletBindingId: `urn:openpc:resource:${id}`,
      signingPayload: '0x02abcd',
    },
  ],
  [
    'deployment-submission',
    { deploymentIntentId: `urn:openpc:resource:${id}`, signedTransaction: '0x02abcd' },
  ],
] as const;

it.each(cases)(
  'binds an optional planned %s ID without changing legacy candidate bytes',
  (kind, fields) => {
    const legacy = transactionCandidate(kind, fields, 'Prepare an exact resource.', id).body;
    expect(legacy).not.toHaveProperty('resourceId');
    const planned = transactionCandidate(
      kind,
      { ...fields, resourceId: id },
      'Prepare an exact resource.',
      id,
    ).body;
    expect(planned).toEqual({ ...legacy, resourceId: id });
    const operation = transactionCandidate(
      kind,
      { ...fields, resourceId: id },
      'Prepare an exact resource.',
      id,
    ).operation;
    const projected = projectApprovalCandidate({
      document: planned,
      candidateDigest: candidateDigest(planned),
      ...operation.binding,
    });
    if (kind === 'deployment-submission') {
      const { signedTransaction: privateBytes, ...visible } = planned as Record<string, unknown>;
      expect(projected.candidate).toEqual(visible);
      expect(projected.redactedFields).toEqual([
        expect.objectContaining({ field: 'signedTransaction', byteLength: 3 }),
      ]);
      expect(privateBytes).toBe('0x02abcd');
    } else expect(projected.candidate).toEqual(planned);
    expect(() =>
      transactionCandidate(
        kind,
        { ...fields, resourceId: 'bad-id' },
        'Prepare an exact resource.',
        id,
      ),
    ).toThrow();
    expect(() =>
      transactionCandidate(
        kind,
        { ...fields, resourceId: id.replace('-7000-', '-4000-') },
        'Prepare an exact resource.',
        id,
      ),
    ).toThrow();
  },
);
