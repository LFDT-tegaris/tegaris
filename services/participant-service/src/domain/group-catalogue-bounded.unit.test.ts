import { expect, it, vi } from 'vitest';
import { authorityReadPaths } from '../../../identity-service/src/db/authority-read-paths.js';
import { groupCatalogueCandidates } from './group-catalogue.js';

vi.mock('../../../identity-service/src/db/authority-read-paths.js', () => ({
  authorityReadPaths: vi.fn(),
}));

it('scans past unreadable groups and returns only enough authorized IDs for the page and next cursor', async () => {
  const rows = Array.from({ length: 80 }, (_, i) => ({
    id: String(i).padStart(3, '0'),
    observed_at: new Date('2026-01-01T00:00:00Z'),
  }));
  const query = vi.fn(async (_sql: string, params: unknown[]) => ({
    rows: rows.filter((r) => !params[3] || r.id > String(params[3])).slice(0, params[4] as number),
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
  const result = await groupCatalogueCandidates(
    { query } as never,
    'participant',
    'actor',
    'domain',
    { search: '', state: 'ALL', limit: 2 },
  );
  expect(result.ids).toEqual(['055', '065', '075']);
  expect(query).toHaveBeenCalledTimes(2);
  expect(query.mock.calls[0]![1][4]).toBe(51);
  expect(query.mock.calls[1]![1][3]).toBe('049');
});

it('rejects ambiguous paths for a scanned group', async () => {
  const query = vi.fn().mockResolvedValue({ rows: [{ id: '001', observed_at: new Date() }] });
  vi.mocked(authorityReadPaths).mockResolvedValue({
    rows: [{ resource_id: '001' }, { resource_id: '001' }],
  } as never);
  await expect(
    groupCatalogueCandidates({ query } as never, 'participant', 'actor', 'domain', {
      search: '',
      state: 'ALL',
      limit: 2,
    }),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1002' });
});
