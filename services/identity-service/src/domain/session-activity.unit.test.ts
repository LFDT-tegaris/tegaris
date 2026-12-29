import type { Pool } from 'pg';
import { expect, it, vi } from 'vitest';
import { PostgresIdentityRepository } from './identity-kernel.js';

it('reads the current session and assurance without updating activity', async () => {
  const repository = new PostgresIdentityRepository({} as Pool);
  const query = vi.fn().mockResolvedValue({ rows: [{ valid_until: null }] });
  const row = {
    participant_id: '018f0000-0000-7000-8000-000000000101',
    session_id: '018f0000-0000-7000-8000-000000000701',
    context_mode: 'PLATFORM',
    privacy_domain_id: null,
    last_seen_at: new Date(0),
    idle_expires_at: new Date(1000),
    absolute_expires_at: new Date(2000),
  };
  const check = vi.fn().mockResolvedValue(row);
  const internal = repository as unknown as {
    scopedTx: (...args: unknown[]) => unknown;
    activeSession: typeof check;
  };
  internal.activeSession = check;
  internal.scopedTx = async (_participant, _action, read) =>
    (read as (client: unknown) => Promise<unknown>)({ query });
  const result = await repository.sessionSnapshot(`${row.participant_id}.${row.session_id}`, {
    recordActivity: false,
  });
  expect(result.lastSeenAt).toBe(row.last_seen_at);
  expect(result.idleExpiresAt).toBe(row.idle_expires_at);
  expect(query).toHaveBeenCalledTimes(1);
  expect(query.mock.calls[0]![0]).toContain('session_step_up_valid_until');
});

it('read-only validation still rejects an invalid session and never refreshes it', async () => {
  const repository = new PostgresIdentityRepository({} as Pool);
  const query = vi.fn();
  const check = vi.fn().mockRejectedValue(new Error('expired'));
  const internal = repository as unknown as {
    scopedTx: (...args: unknown[]) => unknown;
    activeSession: typeof check;
  };
  internal.activeSession = check;
  internal.scopedTx = async (_participant, _action, read) =>
    (read as (client: unknown) => Promise<unknown>)({ query });
  await expect(
    repository.sessionSnapshot(
      '018f0000-0000-7000-8000-000000000101.018f0000-0000-7000-8000-000000000701',
      { recordActivity: false },
    ),
  ).rejects.toThrow('expired');
  expect(check).toHaveBeenCalledWith(
    expect.anything(),
    expect.any(String),
    expect.any(String),
    false,
  );
  expect(query).not.toHaveBeenCalled();
});
