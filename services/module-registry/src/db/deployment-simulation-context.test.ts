import { expect, it, vi } from 'vitest';
import { readDeploymentSimulationContext } from './deployment-simulation-context.js';

const target = '018f0000-0000-7000-8000-000000000801';
const row = {
  targetId: target,
  targetRevision: '1',
  configurationId: 'configuration',
  configurationDigest: 'configuration-digest',
  policyGenerationDigest: 'policy',
  providerId: 'provider',
  providerRevision: '5',
  observationId: 'observation',
  observationDigest: 'observation-digest',
  validUntil: '2030-01-01T00:00:00Z',
  artifactCbor: [0, 127, 255],
  artifactDigest: `sha256:${'11'.repeat(32)}`,
  riskClass: 'HIGH',
};

it('reads the exact scoped target and retains public qualified artifact bytes without granting authority', async () => {
  const query = vi.fn(async () => ({ rowCount: 1, rows: [row] }));
  const result = await readDeploymentSimulationContext(
    { query } as never,
    'participant',
    'privacy',
    `urn:openpc:resource:${target}`,
  );
  expect(query).toHaveBeenCalledWith(expect.any(String), ['participant', 'privacy', target]);
  expect(result).toEqual({
    mode: 'PROSPECTIVE_SIMULATION',
    runtimeTargetId: target,
    sourceDigest: expect.stringMatching(/^[0-9a-f]{64}$/u),
    riskClass: 'HIGH',
    providerArtifactCbor: [0, 127, 255],
    providerArtifactDigest: row.artifactDigest,
  });
  const changed = {
    query: vi.fn(async () => ({ rowCount: 1, rows: [{ ...row, providerRevision: '6' }] })),
  };
  expect(
    (
      await readDeploymentSimulationContext(
        changed as never,
        'participant',
        'privacy',
        `urn:openpc:resource:${target}`,
      )
    ).sourceDigest,
  ).not.toBe(result.sourceDigest);
});

it.each([[], [256], [1.5], ['1'], '0x00', null].map((artifactCbor) => ({ artifactCbor })))(
  'rejects non-owner artifact encoding $artifactCbor',
  async ({ artifactCbor }) => {
    const database = {
      query: vi.fn(async () => ({ rowCount: 1, rows: [{ ...row, artifactCbor }] })),
    };
    await expect(
      readDeploymentSimulationContext(
        database as never,
        'participant',
        'privacy',
        `urn:openpc:resource:${target}`,
      ),
    ).rejects.toThrow('PC-POLICY-2003');
  },
);

it('fails closed for unavailable, ambiguous or wrong-namespace targets', async () => {
  for (const rows of [[], [row, row]]) {
    const database = { query: vi.fn(async () => ({ rowCount: rows.length, rows })) };
    await expect(
      readDeploymentSimulationContext(
        database as never,
        'participant',
        'privacy',
        `urn:openpc:resource:${target}`,
      ),
    ).rejects.toThrow('PC-POLICY-2003');
  }
  const query = vi.fn();
  await expect(
    readDeploymentSimulationContext(
      { query } as never,
      'participant',
      'privacy',
      `urn:openpc:participant:${target}`,
    ),
  ).rejects.toThrow();
  expect(query).not.toHaveBeenCalled();
});
