import { expect, it, vi } from 'vitest';
import { authorityReadPaths } from '../db/authority-read-paths.js';
import { principalCatalogueCandidates } from './principal-catalogue.js';

vi.mock('../db/authority-read-paths.js', () => ({ authorityReadPaths: vi.fn() }));

it('continues past unreadable principals and retains the authorized page boundary', async () => {
  const rows = Array.from({ length: 80 }, (_, i) => ({
    id: String(i).padStart(3, '0'),
    observed_at: new Date('2026-01-01T00:00:00Z'),
  }));
  const query = vi.fn(async (_sql: string, params: unknown[]) => ({
    rows: rows.filter((r) => !params[4] || r.id > String(params[4])).slice(0, params[5] as number),
  }));
  vi.mocked(authorityReadPaths).mockImplementation(
    async (_client, _p, _a, _d, _action, ids) =>
      ({
        rows: ids
          .filter((id) => ['055', '065', '075'].includes(id))
          .map((resource_id) => ({
            resource_id,
            assignment_id: 'assignment',
            delegation_path: [],
          })),
      }) as never,
  );
  const result = await principalCatalogueCandidates(
    { query } as never,
    'participant',
    'actor',
    'domain',
    'session',
    { search: '', state: 'ALL', kind: 'ALL', limit: 2 },
  );
  expect(result.ids).toEqual(['055', '065', '075']);
  expect(query).toHaveBeenCalledTimes(2);
  expect(query.mock.calls[0]![1][5]).toBe(51);
  expect(query.mock.calls[1]![1][4]).toBe('049');
  expect(vi.mocked(authorityReadPaths).mock.calls[0]![7]).toBe('session');
});

it('fails closed rather than claiming an empty complete page when the scan bound is exceeded', async () => {
  let offset = 0;
  const query = vi.fn(async (_sql: string, params: unknown[]) => {
    const count = Math.min(params[5] as number, 16385 - offset);
    const rows = Array.from({ length: count }, (_, i) => ({
      id: String(offset + i).padStart(5, '0'),
      observed_at: new Date('2026-01-01T00:00:00Z'),
    }));
    offset += Math.max(0, count - 1);
    return { rows };
  });
  vi.mocked(authorityReadPaths).mockResolvedValue({ rows: [] } as never);
  await expect(
    principalCatalogueCandidates({ query } as never, 'participant', 'actor', 'domain', 'session', {
      search: '',
      state: 'ALL',
      kind: 'ALL',
      limit: 2,
    }),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1004' });
});
