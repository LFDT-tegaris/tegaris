import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';
import test from 'node:test';

const root = resolve(import.meta.dirname, '../..');
const planPath = resolve(root, 'config/qualification/i09-recovery-store-plan.json');
const runnerPath = resolve(root, 'tests/recovery/run-i09-local-rehearsal.sh');
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const exactPrerequisites = {
  'control': ['openpc_control_owner', 'openpc_control_migrator', 'openpc_backup_operator'],
  'facts': [
    'openpc_facts_lifecycle_owner',
    'openpc_facts_capability_owner',
    'openpc_fact_bridge_writer',
    'openpc_candidate_index_reader',
  ],
  'candidate-index': [
    'openpc_candidate_index_owner',
    'openpc_indexer_writer',
    'openpc_fact_bridge_reader',
    'openpc_candidate_index_reader',
    'openpc_candidate_index_maintenance',
    'openpc_backup_operator',
  ],
};

async function validate(plan) {
  assert.equal(plan.stage, 'I09');
  assert.equal(plan.profile, 'MIG-GREENFIELD-V1');
  assert.deepEqual(
    plan.stores.map(({ id }) => id),
    ['control', 'facts', 'candidate-index'],
  );
  assert.equal(
    new Set(plan.stores.flatMap(({ migrations }) => migrations.map(([path]) => path))).size,
    17,
  );
  const fixtureRoot = process.env.OPENPC_TEST_MIGRATION_ROOT;
  assert.ok(
    fixtureRoot && isAbsolute(fixtureRoot),
    'Prepare migrations as described in tests/README.md',
  );
  for (const store of plan.stores) {
    assert.ok(store.migrations.length > 0);
    assert.deepEqual(store.prerequisites, exactPrerequisites[store.id]);
    for (const [path, expected] of store.migrations) {
      assert.equal(sha256(await readFile(resolve(fixtureRoot, path))), expected, path);
    }
  }
  const runner = await readFile(runnerPath, 'utf8');
  for (const role of plan.stores.find(({ id }) => id === 'candidate-index').prerequisites) {
    assert.match(runner, new RegExp(`CREATE ROLE ${role} `));
  }
}

test('I09 recovery plan closes every real migration and external role prerequisite before execution', async () => {
  await validate(JSON.parse(await readFile(planPath, 'utf8')));
});

test('I09 recovery plan rejects a missing role, migration, or changed migration digest', async () => {
  const plan = JSON.parse(await readFile(planPath, 'utf8'));
  const missingRole = structuredClone(plan);
  missingRole.stores[2].prerequisites.pop();
  await assert.rejects(validate(missingRole));

  const changedDigest = structuredClone(plan);
  changedDigest.stores[0].migrations[0][1] = '0'.repeat(64);
  await assert.rejects(validate(changedDigest));

  const missingMigration = structuredClone(plan);
  missingMigration.stores[1].migrations = [];
  await assert.rejects(validate(missingMigration));
});
