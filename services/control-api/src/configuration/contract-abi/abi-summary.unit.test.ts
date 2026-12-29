import { expect, it, vi } from 'vitest';
import { selectPage } from '../pagination.js';
import { canonicalAbiBytes } from '../contract-assets.js';
import { sha256 } from '../digest.js';
import { readAbiCatalogue } from './abi-read.js';

vi.mock('../pagination.js', () => ({ selectPage: vi.fn() }));

it('checks the canonical ABI digest before returning a compact summary', async () => {
  const canonicalAbi = [{ type: 'event', name: 'Transfer', inputs: [], anonymous: false }];
  const row = {
    abiArtifactId: 'test-id',
    abiDigest: sha256(canonicalAbiBytes(canonicalAbi)),
    provenanceSource: 'MANUAL',
    provenanceLocator: 'test',
    provenanceRetrievedAt: '2026-01-01T00:00:00Z',
    provenanceSourceDigest: 'sha256:test',
    canonicalAbi,
    policyGenerationDigest: null,
    revision: '1',
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
  };
  vi.mocked(selectPage).mockImplementation(
    (_client, _request, options) => options.map(row as never) as never,
  );
  const summary = readAbiCatalogue(
    {} as never,
    { visibility: {} } as never,
    true,
  ) as unknown as Record<string, unknown>;
  expect(summary.abiDigest).toBe(row.abiDigest);
  expect(summary).not.toHaveProperty('canonicalAbi');
  const full = readAbiCatalogue({} as never, { visibility: {} } as never) as unknown as Record<
    string,
    unknown
  >;
  expect(full.canonicalAbi).toEqual(canonicalAbi);
  row.abiDigest = 'sha256:incorrect';
  expect(() => readAbiCatalogue({} as never, { visibility: {} } as never, true)).toThrow();
});
