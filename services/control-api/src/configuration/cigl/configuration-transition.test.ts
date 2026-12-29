import { beforeEach, expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import type { MutationContext } from '../persistence/types.js';
import type { ActivateCiglProfiles } from './activation-contract.js';
import { fenceCiglConfigurationTransition } from './configuration-transition.js';

const mocks = vi.hoisted(() => ({ authorize: vi.fn(), core: vi.fn() }));
vi.mock('../../../../module-registry/src/db/runtime-artifact-materialization.js', () => ({
  authorizeRuntimeArtifactRead: mocks.authorize,
}));
vi.mock('../core-command.js', () => ({ configurationCoreCommand: mocks.core }));
const digest = `sha256:${'ab'.repeat(32)}`;
const nextDigest = `sha256:${'cd'.repeat(32)}`;
const context = {
  resourceId: 'target',
  authorization: { participantId: 'participant', privacyDomainId: 'privacy' },
} as MutationContext;
const input = {
  expectedRevision: '3',
  expectedGenerationDigest: digest,
  profiles: [],
  configurationTransition: {
    expectedConfigurationDigest: digest,
    configurationInputId: 'successor',
    configurationDigest: nextDigest,
  },
} as unknown as ActivateCiglProfiles;
const source = {
  previous_input_id: 'original',
  next_input_id: 'successor',
  provider_id: 'provider',
  provider_digest: digest,
};
const payload = { previous_cbor: Buffer.from([1]), next_cbor: Buffer.from([2]) };
const client = (rows: unknown[], rowCount = rows.length) => {
  const query = vi
    .fn()
    .mockResolvedValueOnce({ rows: [], rowCount: 1 })
    .mockResolvedValueOnce({ rows: [], rowCount: 1 })
    .mockResolvedValueOnce({ rows, rowCount })
    .mockResolvedValueOnce({ rows: [payload], rowCount: 1 });
  return { query, pool: { query } as unknown as PoolClient };
};
beforeEach(() => {
  vi.clearAllMocks();
  mocks.authorize.mockResolvedValue(undefined);
  mocks.core.mockReturnValue({ identity: 'PC-CIGL-CONFIGURATION-TRANSITION-1', authority: 'NONE' });
});
it('materializes exact owned inputs through the existing source owner and compares native semantics', async () => {
  const { query, pool } = client([source]);
  await fenceCiglConfigurationTransition(pool, context, input);
  expect(mocks.authorize.mock.calls).toEqual([
    [pool, 'original'],
    [pool, 'successor'],
  ]);
  expect(mocks.core).toHaveBeenCalledWith('VALIDATE_CIGL_CONFIGURATION_TRANSITION', {
    previousConfigurationCbor: [1],
    previousConfigurationDigest: digest.slice(7),
    configurationCbor: [2],
    configurationDigest: nextDigest.slice(7),
    providerResourceId: 'provider',
    providerArtifactDigest: digest.slice(7),
  });
  expect(query.mock.calls[2]![1]).toEqual([
    'target',
    'participant',
    'privacy',
    '3',
    digest,
    digest,
    'successor',
    nextDigest,
    '[]',
    null,
  ]);
  const sql = query.mock.calls[2]![0] as string;
  for (const predicate of [
    "probe.state='OBSERVED'",
    'probe.configuration_digest=$8',
    'work.execution_attempt_id=observation.execution_attempt_id',
    "previous.cigl_profile_selection->'profiles'=$9::jsonb",
    'successor.module_installation_id=previous_input.module_installation_id',
    'for share of provider',
  ])
    expect(sql).toContain(predicate);
});
it('rejects absent, ambiguous or foreign sources before materialization', async () => {
  for (const rows of [[], [source, source]]) {
    const { pool } = client(rows);
    await expect(fenceCiglConfigurationTransition(pool, context, input)).rejects.toThrow(
      'PC-DATA-6007',
    );
  }
  expect(mocks.authorize).not.toHaveBeenCalled();
  expect(mocks.core).not.toHaveBeenCalled();
});
it('rejects combined renewal and malformed or granting native responses', async () => {
  const { pool } = client([source]);
  await expect(
    fenceCiglConfigurationTransition(pool, context, {
      ...input,
      policyRenewal: {},
    } as ActivateCiglProfiles),
  ).rejects.toThrow('PC-DATA-6004');
  for (const result of [
    null,
    [],
    { identity: 'wrong', authority: 'NONE' },
    { identity: 'PC-CIGL-CONFIGURATION-TRANSITION-1', authority: 'ACTIVE' },
    { identity: 'PC-CIGL-CONFIGURATION-TRANSITION-1', authority: 'NONE', ready: true },
  ]) {
    mocks.core.mockReturnValueOnce(result);
    await expect(
      fenceCiglConfigurationTransition(client([source]).pool, context, input),
    ).rejects.toThrow('PC-DATA-6007');
  }
});
it('propagates failed materialization or native comparison without a queued effect', async () => {
  mocks.authorize.mockRejectedValueOnce(new Error('source denied'));
  await expect(
    fenceCiglConfigurationTransition(client([source]).pool, context, input),
  ).rejects.toThrow('source denied');
  expect(mocks.core).not.toHaveBeenCalled();
  mocks.core.mockImplementationOnce(() => {
    throw new Error('native mismatch');
  });
  await expect(
    fenceCiglConfigurationTransition(client([source]).pool, context, input),
  ).rejects.toThrow('native mismatch');
});

it('requires the native-observed read bounds to equal the exact governed selection', async () => {
  const { query, pool } = client([source]);
  const readBlockAuthority = {
    mode: 'CANONICAL_RANGE' as const,
    minimum_block: '16',
    maximum_block: '18',
  };
  await fenceCiglConfigurationTransition(pool, context, {
    ...input,
    configurationTransition: { ...input.configurationTransition!, readBlockAuthority },
  });
  expect(query.mock.calls[2]![1].at(-1)).toBe(JSON.stringify(readBlockAuthority));
  expect(query.mock.calls[2]![0]).toContain(
    "probe.observation->'read_block_authority' IS NOT DISTINCT FROM $10::jsonb",
  );
});

it('locks both immutable sources through the scoped owner without restoring payload privileges', async () => {
  const { query, pool } = client([source]);
  await fenceCiglConfigurationTransition(pool, context, input);
  for (const [index, configuration] of [digest, nextDigest].sort().entries()) {
    expect(query.mock.calls[index]).toEqual([
      'select openpc.lock_runtime_artifact_originals($1::uuid,$2::uuid,$3::bytea)',
      ['participant', 'privacy', Buffer.from(configuration.slice(7), 'hex')],
    ]);
  }
  expect(query.mock.calls[2]![0]).not.toContain('for share of previous_input');
  expect(query.mock.calls[2]![0]).not.toContain('for share of successor');
});
it('preserves scoped owner and concurrency rejection before materialization', async () => {
  const { query, pool } = client([source]);
  query
    .mockReset()
    .mockRejectedValueOnce(Object.assign(new Error('owner busy'), { code: '40001' }));
  await expect(fenceCiglConfigurationTransition(pool, context, input)).rejects.toMatchObject({
    code: '40001',
  });
  expect(query).toHaveBeenCalledTimes(1);
  expect(mocks.authorize).not.toHaveBeenCalled();
  expect(mocks.core).not.toHaveBeenCalled();
});
