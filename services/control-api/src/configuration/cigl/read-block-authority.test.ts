import { expect, it } from 'vitest';
import { readBlockAuthoritySchema } from './read-block-authority.js';
import { providerProfileResponseSchema } from '../resource-contracts.js';

it('preserves exact reviewed inclusive bounds beyond the JavaScript integer ceiling', () => {
  const bounds = {
    mode: 'CANONICAL_RANGE',
    minimum_block: '9007199254740993',
    maximum_block: '9007199254740995',
  };
  expect(readBlockAuthoritySchema.parse(bounds)).toEqual(bounds);
  const pinned = {
    mode: 'PINNED',
    block_number: '16',
    block_hash: 'ab'.repeat(32),
    state_root: 'cd'.repeat(32),
  };
  expect(readBlockAuthoritySchema.parse(pinned)).toEqual(pinned);
});

it('rejects implicit history, inverted or malformed bounds and unsupported fields', () => {
  for (const input of [
    { mode: 'LATEST' },
    { mode: 'CANONICAL_RANGE', minimum_block: 'latest', maximum_block: 'pending' },
    {
      mode: 'PINNED',
      block_number: 'latest',
      block_hash: 'ab'.repeat(32),
      state_root: 'cd'.repeat(32),
    },
    { mode: 'CANONICAL_RANGE', minimum_block: '1' },
    { mode: 'CANONICAL_RANGE', minimum_block: 1, maximum_block: 2 },
    { mode: 'CANONICAL_RANGE', minimum_block: '3', maximum_block: '2' },
    { mode: 'CANONICAL_RANGE', minimum_block: '01', maximum_block: '2' },
    { mode: 'CANONICAL_RANGE', minimum_block: '1', maximum_block: '18446744073709551616' },
    { mode: 'CANONICAL_RANGE', minimum_block: '1', maximum_block: '2', latest: true },
    { mode: 'PINNED', block_number: '16', block_hash: 'bad', state_root: 'cd'.repeat(32) },
  ])
    expect(readBlockAuthoritySchema.safeParse(input).success).toBe(false);
});

it('retains actual authorized bounds in the supported provider readback contract', () => {
  const readBlockAuthority = { mode: 'CANONICAL_RANGE', minimum_block: '16', maximum_block: '18' };
  const response = {
    providerProfileId: 'urn:openpc:resource:019963de-8824-7000-8000-000000000001',
    participantId: 'urn:openpc:participant:019963de-8824-7000-8000-000000000002',
    chainId: '42',
    endpointSecretRef: 'urn:openpc:secret:019963de-8824-7000-8000-000000000003',
    behaviorFingerprint: `sha256:${'ab'.repeat(32)}`,
    state: 'QUALIFIED',
    authority: 'NEVER_GRANTS',
    revision: '1',
    createdAt: '2026-10-15T00:00:00.000000Z',
    updatedAt: '2026-10-15T00:00:00.000000Z',
    readBlockAuthority,
  };
  expect(providerProfileResponseSchema.parse(response).readBlockAuthority).toEqual(
    readBlockAuthority,
  );
  expect(
    providerProfileResponseSchema.safeParse({
      ...response,
      readBlockAuthority: { ...readBlockAuthority, maximum_block: 'latest' },
    }).success,
  ).toBe(false);
});
