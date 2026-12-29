import { isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';

function fixtureRoot(): string {
  const root = process.env.OPENPC_TEST_MIGRATION_ROOT;
  if (!root || !isAbsolute(root)) {
    throw new Error('Prepare the migration fixtures as described in tests/README.md');
  }
  return root;
}

export function migrationSources(): string {
  return join(fixtureRoot(), 'migrations/postgres');
}

export function migrationSourceUrl(relativePath: string): URL {
  return pathToFileURL(join(migrationSources(), relativePath));
}

export function compactControlSql(): string {
  return join(fixtureRoot(), 'compact-v1/control.sql');
}
