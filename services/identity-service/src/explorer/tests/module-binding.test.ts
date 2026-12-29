import { readFile } from 'node:fs/promises';
import { expect, it } from 'vitest';
import { explorerInstallationBinding, type ExplorerInstallationMember } from '../module-binding.js';
import type { ExplorerRegistration } from '../registration.js';

it('agrees with the Runtime Agent installation binding and detects a changed revision', async () => {
  const fixture = JSON.parse(
    await readFile(
      new URL(
        '../../../../runtime-agent/tests/privacy_explorer/module_binding.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    registration: Pick<
      ExplorerRegistration,
      'registration_id' | 'scope_id' | 'chain_id' | 'genesis_hash'
    >;
    scope: ExplorerRegistration['participants'][number];
    members: ExplorerInstallationMember[];
    expected_digest: string;
  };
  const { registration, scope, members } = fixture;
  const binding = explorerInstallationBinding(registration, scope, members).toString('hex');
  expect(binding).toBe(fixture.expected_digest);
  expect(
    explorerInstallationBinding(registration, scope, [...members].reverse()).toString('hex'),
  ).toBe(binding);
  const [first, ...others] = members;
  const [id, installation, , manifest, configuration] = first!;
  expect(
    explorerInstallationBinding(registration, scope, [
      [id, installation, '2', manifest, configuration],
      ...others,
    ]).toString('hex'),
  ).not.toBe(binding);
});
