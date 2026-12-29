import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');

test('I09 recovery runbook preserves local-only rehearsal ownership and failure closure', async () => {
  const runbook = await readFile(
    resolve(root, 'ops/runbooks/i09-local-recovery-rehearsal.md'),
    'utf8',
  );

  assert.match(runbook, /Node `24\.19\.0` and pnpm `11\.20\.0`/);
  assert.match(runbook, /control-pg`, `fact-pg`, and `candidate-index-pg`/);
  assert.match(runbook, /OPENPC_I09_TMP_ROOT/);
  assert.match(runbook, /OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V2/);
  assert.match(runbook, /_i09_restored/);
  assert.match(runbook, /NOT_PROVEN_OPEN/);
  assert.match(runbook, /Do not discard evidence/);
  assert.doesNotMatch(
    runbook,
    /production data, credentials, endpoints, or a\n+live migration.*allowed/iu,
  );
});
