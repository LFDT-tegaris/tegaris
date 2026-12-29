import type { Pool } from 'pg';
import { afterEach, expect, it, vi } from 'vitest';
import { readPolicyAuthoringContext } from './rpc-access-read-store.js';
import type { PublicApprovalScope } from './public-approval-store.js';
const fence = vi.hoisted(() => vi.fn());
vi.mock('../../../identity-service/src/db/authority-fence.js', () => ({
  fenceBoundAuthorities: fence,
}));
const scope = {
  participantId: 'participant',
  privacyDomainId: 'privacy',
  operationId: 'original',
  actionIntentId: 'read',
  authority: {},
} as PublicApprovalScope;
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  fence.mockReset();
});
function fixture(rollbackFailure = false, commitError?: unknown) {
  const clients = Array.from({ length: 5 }, () => ({
    query: vi.fn(async (sql: string) => {
      if (sql === 'rollback' && rollbackFailure) throw new Error('lost connection');
      if (sql === 'commit' && commitError) throw commitError;
      return { rows: [], rowCount: 0 };
    }),
    release: vi.fn(),
  }));
  let index = 0;
  return { clients, pool: { connect: vi.fn(async () => clients[index++]!) } as unknown as Pool };
}
it('rechecks the same authority after four confirmed read aborts and releases only the final result', async () => {
  vi.useFakeTimers();
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
  const { pool, clients } = fixture();
  fence
    .mockRejectedValueOnce({ code: '40001' })
    .mockRejectedValueOnce({ code: '40P01' })
    .mockRejectedValueOnce({ code: '40001' })
    .mockRejectedValueOnce({ code: '40001' })
    .mockResolvedValue(undefined);
  const pending = readPolicyAuthoringContext(pool, scope);
  await vi.runAllTimersAsync();
  await expect(pending).resolves.toMatchObject({
    simulationWorkloads: [],
    completeness: 'COMPLETE',
  });
  expect(fence).toHaveBeenCalledTimes(6);
  for (const c of clients.slice(0, 4)) {
    expect(c.query).toHaveBeenCalledWith('rollback');
    expect(c.query).not.toHaveBeenCalledWith('commit');
    expect(c.release).toHaveBeenCalledWith(false);
  }
});
it('does not release a snapshot when authority is revoked at the second fence', async () => {
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
  const { pool, clients } = fixture();
  fence.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('revoked'));
  await expect(readPolicyAuthoringContext(pool, scope)).rejects.toMatchObject({
    code: 'PC-POLICY-2005',
  });
  expect(pool.connect).toHaveBeenCalledTimes(1);
  expect(clients[0]!.query).not.toHaveBeenCalledWith('commit');
});
it.each(['unknown rollback', 'unknown commit', 'permission denial'])(
  'does not retry %s',
  async (reason) => {
    vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const { pool, clients } = fixture(
      reason === 'unknown rollback',
      reason === 'unknown commit' ? { code: 'ECONNRESET' } : undefined,
    );
    if (reason === 'unknown commit') fence.mockResolvedValue(undefined);
    else fence.mockRejectedValue({ code: reason === 'permission denial' ? '42501' : '40001' });
    await expect(readPolicyAuthoringContext(pool, scope)).rejects.toMatchObject({
      code: 'PC-POLICY-2005',
    });
    expect(pool.connect).toHaveBeenCalledTimes(1);
    expect(clients[0]!.release).toHaveBeenCalledWith(reason === 'unknown rollback');
  },
);
