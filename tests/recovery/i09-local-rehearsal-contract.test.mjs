import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');

test('I09 local recovery rehearsal is profile-bound, synthetic, and cleanup-owned', async () => {
  const runner = await readFile(resolve(root, 'tests/recovery/run-i09-local-rehearsal.sh'), 'utf8');

  assert.match(runner, /OPENPC_I09_TMP_ROOT is required/);
  assert.match(runner, /temporary root must be outside repository/);
  assert.match(runner, /authenticateProfile/);
  assert.match(runner, /profileRegistrySha256/);
  assert.match(runner, /MIG-GREENFIELD-V1/);
  assert.match(runner, /pg_dump -Fc/);
  assert.match(runner, /pg_restore/);
  assert.match(runner, /down --volumes --remove-orphans/);
  assert.match(runner, /PASS_ZERO_CONTAINER_AND_VOLUME_RESIDUE/);
  for (const store of ['control_pg', 'fact_pg', 'candidate_index_pg']) {
    assert.match(
      runner,
      new RegExp(
        `openssl rand -hex 32 >\\"\\$\\{OPENPC_I09_SECRET_ROOT\\}/${store}_password\\.txt`,
      ),
    );
    assert.doesNotMatch(runner, new RegExp(`cp .*${store}_password\\.txt`));
  }
  assert.match(runner, /rm -rf -- "\$\{OPENPC_I09_SECRET_ROOT\}" "\$\{run_root\}\/valkey-tls"/);
  assert.doesNotMatch(runner, /--privileged/);
});
