import { describe, expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { readPrincipalProposalSummary, readPrincipalSummary } from './principal-lifecycle.js';

describe('principal summary', () => {
  it('reads only the principal catalogue fields in the participant scope', async () => {
    const query = vi.fn().mockResolvedValue({
      rows: [
        {
          principal_id: 'principal-id',
          participant_id: 'participant-id',
          display_label: 'Operator',
          kind: 'USER',
          state: 'ACTIVE',
        },
      ],
    });
    const effect = await readPrincipalSummary(
      { query } as unknown as PoolClient,
      'participant-id',
      'principal-id',
    );
    expect(effect).toEqual({
      principalId: 'principal-id',
      participantId: 'participant-id',
      displayLabel: 'Operator',
      kind: 'USER',
      state: 'ACTIVE',
    });
    expect(query).toHaveBeenCalledTimes(1);
    expect(query.mock.calls[0]![1]).toEqual(['participant-id', 'principal-id']);
    expect(query.mock.calls[0]![0]).not.toMatch(
      /mutation_candidate|participant_membership|authority_epoch/,
    );
  });
});

it('keeps the candidate binding and derives the same mutation used by the full proposal', async () => {
  const query = vi.fn().mockResolvedValue({
    rowCount: 1,
    rows: [
      {
        catalog_operation_id: 'ID-OP-MEMBERSHIP-REMOVE',
        state: 'READY',
        display_label: 'Operator',
        kind: 'USER',
      },
    ],
  });
  const digest = `sha256:${'ab'.repeat(32)}`;
  const summary = await readPrincipalProposalSummary(
    { query } as unknown as PoolClient,
    'participant',
    'domain',
    'principal',
    digest,
  );
  expect(summary).toEqual({
    candidateDigest: digest,
    resourceId: 'principal',
    mutation: 'REMOVE',
    state: 'READY',
    label: 'Operator',
    kind: 'USER',
  });
  expect(query.mock.calls[0]![0]).toContain('for share of candidate');
  expect(query.mock.calls[0]![1]).toEqual([
    'participant',
    'domain',
    'principal',
    Buffer.from('ab'.repeat(32), 'hex'),
  ]);
  query.mockResolvedValueOnce({ rowCount: 0, rows: [] });
  await expect(
    readPrincipalProposalSummary(
      { query } as unknown as PoolClient,
      'participant',
      'domain',
      'principal',
      digest,
    ),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1008' });
});
