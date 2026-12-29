import { describe, expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { readRoleSummary } from './role-lifecycle.js';

describe('role summary', () => {
  it('returns the scoped role identifiers without fetching permissions or mutation history', async () => {
    const query = vi.fn().mockResolvedValue({
      rows: [
        {
          authority_role_id: 'role-id',
          participant_id: 'participant-id',
          role_id: 'urn:openpc:role:role-id',
          display_name: 'Readers',
          state: 'ACTIVE',
          role_class: 'RUNTIME',
        },
      ],
    });
    const effect = await readRoleSummary(
      { query } as unknown as PoolClient,
      'participant-id',
      'role-id',
    );
    expect(effect).toEqual({
      id: 'role-id',
      participantId: 'participant-id',
      roleId: 'urn:openpc:role:role-id',
      displayName: 'Readers',
      state: 'ACTIVE',
      roleClass: 'RUNTIME',
    });
    expect(query).toHaveBeenCalledTimes(1);
    expect(query.mock.calls[0]![1]).toEqual(['participant-id', 'role-id']);
    expect(query.mock.calls[0]![0]).not.toMatch(
      /mutation_candidate|permission_operation_ids|action_intent_ids/,
    );
  });
});
