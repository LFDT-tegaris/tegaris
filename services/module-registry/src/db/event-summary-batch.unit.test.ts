import { beforeEach, expect, it, vi } from 'vitest';
import { canonicalAbiBytes } from '../../../control-api/src/configuration/contract-assets.js';
import { sha256 } from '../../../control-api/src/configuration/digest.js';

const mocks = vi.hoisted(() => ({
  query: vi.fn(),
  scopes: [] as unknown[],
  admissions: [] as unknown[],
}));
vi.mock('./public-approval-store.js', () => ({
  assertActionIntent: vi.fn(),
  inScope: async (
    _pool: unknown,
    scope: unknown,
    read: (client: unknown) => unknown,
    dependencies: ((client: unknown) => unknown) | undefined,
    options: unknown,
  ) => {
    mocks.scopes.push({ scope, options });
    if (dependencies) mocks.admissions.push(await dependencies({ query: mocks.query }));
    return read({ query: mocks.query });
  },
}));
vi.mock('./module-lifecycle-store.js', () => ({ requireParticipantModule: vi.fn() }));

import { readEventSummaryMetadata, readEventSummaryNames } from './event-summary-batch.js';
import { requireParticipantModule } from './module-lifecycle-store.js';

beforeEach(() => {
  mocks.query.mockReset();
  mocks.scopes.length = 0;
  mocks.admissions.length = 0;
  vi.mocked(requireParticipantModule).mockClear();
});

function selection(abiDigest: string) {
  const scope = {
    participantId: 'participant',
    privacyDomainId: 'privacy',
    principalId: 'principal',
    operationId: 'operation',
    actionIntentId: 'ACT-POLICY_VERSIONS_READ_RESOURCE-V1',
    authority: {
      actionIntentId: 'ACT-POLICY_VERSIONS_READ_RESOURCE-V1',
      resourceId: 'version',
      sessionId: 'session',
    },
  };
  return {
    source: {
      versionId: 'version',
      policyId: 'policy',
      semanticVersion: '1.0.0',
      digest: 'ab',
      document: { visibilityPolicies: [] },
      identity: { bindingId: 'binding', bindingRevision: '2', abiDigest, roleId: 'role' },
      scope,
    },
    bindingAuthority: { actionIntentId: 'binding', resourceId: 'binding' },
  } as never;
}

it('batches metadata, hides inaccessible role names and omits invalid ABI digests', async () => {
  const digest = sha256(canonicalAbiBytes([]));
  mocks.query
    .mockResolvedValueOnce({ rows: [{ id: 'version', digest: Buffer.from('ab', 'hex') }] })
    .mockResolvedValueOnce({ rows: [{ digest, canonical_abi: [] }] })
    .mockResolvedValueOnce({
      rows: [
        {
          id: 'binding',
          revision: '2',
          state: 'BOUND',
          abi_digest: digest,
          name: 'Contract',
          address: '0x123',
        },
      ],
    })
    .mockResolvedValueOnce({ rows: [] });
  const values = await readEventSummaryMetadata({} as never, [selection(digest)]);
  expect(values).toEqual([
    {
      policyVersionId: 'urn:openpc:policy-version:version',
      policySetId: 'urn:openpc:policy-set:policy',
      semanticVersion: '1.0.0',
      roleName: null,
      contractName: 'Contract',
      contractAddress: '0x123',
    },
  ]);
  expect(mocks.query).toHaveBeenCalledTimes(4);
  expect(mocks.query.mock.calls[3]![0]).toContain('live_read_authority');
  expect(values[0]).not.toHaveProperty('events');
  mocks.query.mockReset();
  mocks.query
    .mockResolvedValueOnce({ rows: [{ id: 'version', digest: Buffer.from('ab', 'hex') }] })
    .mockResolvedValueOnce({ rows: [{ digest, canonical_abi: [{ type: 'error' }] }] })
    .mockResolvedValueOnce({ rows: [] })
    .mockResolvedValueOnce({ rows: [] });
  expect(await readEventSummaryMetadata({} as never, [selection(digest)])).toEqual([]);
});

it('requires a separate policy-set authority and module admission for names', async () => {
  const item = selection(sha256(canonicalAbiBytes([]))) as { source: unknown };
  const policyAuthority = {
    actionIntentId: 'ACT-POLICY_SETS_READ_RESOURCE-V1',
    resourceId: 'policy',
    sessionId: 'session',
  };
  mocks.query.mockResolvedValueOnce({
    rows: [{ id: 'policy', name: 'Event policy', state: 'ACTIVE', active_digests: ['sha256:one'] }],
  });
  const names = await readEventSummaryNames(
    {} as never,
    [{ source: item.source, policyAuthority } as never],
    (() => {}) as never,
  );
  expect(names.get('policy')).toBe('Event policy');
  expect(requireParticipantModule).toHaveBeenCalledTimes(1);
  expect(mocks.query.mock.calls[0]![0]).toContain('live_read_authority');
  expect(mocks.scopes[0]).toMatchObject({
    scope: { actionIntentId: 'ACT-POLICY_SETS_READ_RESOURCE-V1' },
    options: { moduleRead: true },
  });
});
