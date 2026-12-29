import { ContractError, PolicyDocumentRejection } from '../domain/errors.js';
import type { Pool } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { inScope, type PublicApprovalScope } from './public-approval-store.js';

const fence = vi.hoisted(() => vi.fn());
vi.mock('../../../identity-service/src/db/authority-fence.js', () => ({
  fenceBoundAuthorities: fence,
  AuthorityFenceError: class extends Error {},
}));
const scope = {
  participantId: 'participant',
  operationId: 'same-original',
  actionIntentId: 'same-action',
  authority: {},
} as PublicApprovalScope;
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  fence.mockReset();
});

function fixture(failRollback = false, commitFailure?: unknown) {
  const clients = Array.from({ length: 5 }, () => ({
    query: vi.fn(async (sql: string) => {
      if (failRollback && sql === 'rollback') throw new Error('connection lost');
      if (commitFailure && sql === 'commit') throw commitFailure;
      return { rows: [], rowCount: 0 };
    }),
    release: vi.fn(),
  }));
  let next = 0;
  const pool = { connect: vi.fn(async () => clients[next++]!) } as unknown as Pool;
  return { clients, pool };
}
describe('public governance confirmed-abort retry', () => {
  it('reconstructs and fences the same original after four transient aborts', async () => {
    vi.useFakeTimers();
    vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const { pool, clients } = fixture();
    const work = vi.fn(async () => 'committed');
    fence
      .mockRejectedValueOnce({ code: '40001' })
      .mockRejectedValueOnce({ code: '40P01' })
      .mockRejectedValueOnce({ code: '40001' })
      .mockRejectedValueOnce({ code: '40001' })
      .mockResolvedValue(undefined);
    const pending = inScope(pool, scope, work);
    await vi.runAllTimersAsync();
    await expect(pending).resolves.toBe('committed');
    expect(work).toHaveBeenCalledTimes(1);
    expect(fence).toHaveBeenCalledTimes(5);
    for (const c of clients.slice(0, 4)) {
      expect(c.query).toHaveBeenCalledWith('rollback');
      expect(c.query).not.toHaveBeenCalledWith('commit');
      expect(c.release).toHaveBeenCalledWith(false);
    }
    expect(clients[4]!.query).toHaveBeenCalledWith('commit');
  });
  it('does not retry after rollback cannot be confirmed', async () => {
    const { pool, clients } = fixture(true);
    const error = { code: '40001' };
    fence.mockRejectedValue(error);
    await expect(inScope(pool, scope, vi.fn())).rejects.toBe(error);
    expect(pool.connect).toHaveBeenCalledTimes(1);
    expect(clients[0]!.release).toHaveBeenCalledWith(true);
  });
  it('does not replay a callback after its commit response is lost', async () => {
    const error = { code: 'ECONNRESET' };
    const { pool, clients } = fixture(false, error);
    fence.mockResolvedValue(undefined);
    const work = vi.fn(async () => 'effect prepared');
    await expect(inScope(pool, scope, work)).rejects.toBe(error);
    expect(pool.connect).toHaveBeenCalledTimes(1);
    expect(work).toHaveBeenCalledTimes(1);
    expect(clients[0]!.query).toHaveBeenCalledWith('commit');
  });
  it('does not retry a genuine authorization denial', async () => {
    const { pool } = fixture();
    const error = { code: '42501' };
    fence.mockRejectedValue(error);
    await expect(inScope(pool, scope, vi.fn())).rejects.toBe(error);
    expect(pool.connect).toHaveBeenCalledTimes(1);
  });
});

it('labels only a confirmed semantic rejection rolled back before COMMIT', async () => {
  const { pool, clients } = fixture();
  fence.mockResolvedValue(undefined);
  await expect(
    inScope(pool, scope, async () => {
      throw new PolicyDocumentRejection();
    }),
  ).rejects.toMatchObject({ rollbackConfirmed: true, code: 'PC-POLICY-2003' });
  expect(clients[0]!.query).not.toHaveBeenCalledWith('commit');
  expect(clients[0]!.query).toHaveBeenCalledWith('rollback');
  expect(pool.connect).toHaveBeenCalledOnce();
});
it.each(['rollback', 'commit', 'generic'] as const)(
  'never labels %s uncertainty as a document rejection',
  async (mode) => {
    const error = new PolicyDocumentRejection();
    const { pool } = fixture(mode === 'rollback', mode === 'commit' ? error : undefined);
    fence.mockResolvedValue(undefined);
    const work = async () => {
      if (mode !== 'commit') throw mode === 'generic' ? new ContractError('PC-POLICY-2003') : error;
      return 'prepared';
    };
    await expect(inScope(pool, scope, work)).rejects.not.toMatchObject({ rollbackConfirmed: true });
    expect(pool.connect).toHaveBeenCalledOnce();
  },
);
