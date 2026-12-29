import { expect, it, vi } from 'vitest';
import { selectPage } from '../pagination.js';
import { readBindingCatalogue } from './catalogue-query.js';

vi.mock('../pagination.js', () => ({ selectPage: vi.fn() }));

it('excludes transaction policy only for summary projection and retains binding metadata joins', () => {
  vi.mocked(selectPage).mockReturnValue({} as never);
  const request = { visibility: {}, filter: undefined } as never;
  readBindingCatalogue({} as never, request, true);
  const summary = vi.mocked(selectPage).mock.calls[0]![2];
  expect(summary.projection).not.toContain('transaction_policy');
  expect(summary.table).toContain('join control.abi_artifact');
  expect(summary.table).toContain('join control.logical_contract_asset');
  readBindingCatalogue({} as never, request);
  const full = vi.mocked(selectPage).mock.calls[1]![2];
  expect(full.projection).toContain('transaction_policy');
});
