import { describe, expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { readGroup, readGroupProposalSummary, readGroupSummary } from './group-lifecycle.js';
import { canonicalAuthorizationDigest } from '../../../identity-service/src/contracts/authorization.js';

describe('group summary', () => {
  it('returns the same group record as detail without querying members', async () => {
    const row = {
      authority_group_id: 'group-id',
      participant_id: 'participant-id',
      group_name: 'Operators',
      state: 'ACTIVE',
      row_version: '2',
      created_at: new Date('2026-01-01T00:00:00Z'),
      updated_at: new Date('2026-01-02T00:00:00Z'),
      last_mutation_operation_id: null,
    };
    const query = vi.fn().mockResolvedValueOnce({ rows: [row] });
    const summary = await readGroupSummary(
      { query } as unknown as PoolClient,
      'participant-id',
      'group-id',
    );
    expect(query).toHaveBeenCalledTimes(1);
    expect(query.mock.calls[0]![0]).not.toContain('authority_group_member');
    expect(query.mock.calls[0]![1]).toEqual(['participant-id', 'group-id']);

    query.mockResolvedValueOnce({ rows: [row] }).mockResolvedValueOnce({ rows: [] });
    const detail = await readGroup(
      { query } as unknown as PoolClient,
      'participant-id',
      'group-id',
    );
    expect(detail.effect).toEqual(summary);
    expect(detail.members).toEqual([]);
    expect(detail.nextCursor).toBeNull();
    expect(query).toHaveBeenCalledTimes(3);
    expect(query.mock.calls[2]![0]).toContain('authority_group_member');
  });
});

it('binds a group approval summary to the exact valid signed candidate', async () => {
  const groupId = '018f0000-0000-7000-8000-000000000801';
  const candidate = { mutation: 'CREATE', groupId, groupName: 'Operators', expectedRevision: '0' };
  const digest = canonicalAuthorizationDigest(candidate);
  const query = vi
    .fn()
    .mockResolvedValue({
      rowCount: 1,
      rows: [
        {
          maker_principal_id: 'maker',
          expected_revision: '0',
          state: 'READY',
          candidate_document: candidate,
          catalog_operation_id: 'ID-OP-GROUP-CREATE',
        },
      ],
    });
  const summary = await readGroupProposalSummary(
    { query } as unknown as PoolClient,
    'participant',
    'domain',
    groupId,
    digest,
    'approval',
  );
  expect(summary).toEqual({
    candidateDigest: digest,
    approvalRequestId: 'approval',
    makerPrincipalId: 'maker',
    catalogOperationId: 'ID-OP-GROUP-CREATE',
    state: 'READY',
  });
  expect(query.mock.calls[0]![1].slice(3, 5)).toEqual(['approval', groupId]);
  await expect(
    readGroupProposalSummary(
      { query } as unknown as PoolClient,
      'participant',
      'domain',
      groupId,
      `sha256:${'00'.repeat(32)}`,
      'approval',
    ),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1008' });
});
