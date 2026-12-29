import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { migrationSources } from '../../fixtures/installation/migration-sources.ts';
import { orderIdentityEnvelopeSigningPrerequisite } from '../../../services/identity-service/src/db/identity-envelope-signing-upgrade.mjs';
import { orderQaSessionDurationUpgrade } from '../../../services/identity-service/src/db/qa-duration-profile-guards.mjs';

const discoveryApprovalResumeFile =
  'tests/integration/identity/postgres-discovery-approval-resume.test.ts';

function discoveryApprovalResumeSelection(runner) {
  const start = runner.indexOf('test_files=(');
  const end = runner.indexOf('\ntest_filter=()', start);
  assert(start > 0 && end > start);
  return runner.slice(start, end);
}

function discoveryApprovalResumeMigration(runner) {
  const start = runner.indexOf('  control_mode=control\n');
  const end = runner.indexOf('\nfi\ndocker exec -i "$container" psql', start);
  assert(start > 0 && end > start);
  assert(end < runner.indexOf('export OPENPC_I02_ADMIN_DATABASE_URL='));
  return runner.slice(start, end);
}

function discoveryApprovalResumeDispatch(runner) {
  const start = runner.indexOf(
    'if [[ "${test_files[0]}" == tests/integration/runtime-fixtures/control-installation.test.mjs ',
    runner.indexOf('export OPENPC_I02_ADMIN_DATABASE_URL='),
  );
  const end = runner.indexOf('\nfi\n# Initial trust verification', start);
  assert(start > 0 && end > start);
  return runner.slice(start, end + 4);
}

async function discoveryApprovalResumeScratch(t) {
  const root = await mkdtemp(
    join(process.env.OPENPC_TEST_TMP_ROOT ?? tmpdir(), 'discovery-resume-invocation-'),
  );
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

// Execute the actual bounded runner branches with closed command stubs. These
// tests qualify invocation/setup only; they never allocate PostgreSQL or claim
// the five database cases passed.
test('Discovery approval RESUME selects installation-only setup without changing existing selectors', async (t) => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const root = await discoveryApprovalResumeScratch(t);
  for (const [file, mode] of [
    [discoveryApprovalResumeFile, 'control-installation'],
    ['tests/integration/runtime-fixtures/control-installation.test.mjs', 'control-installation'],
    ['tests/integration/identity/postgres-recovery-journey.test.ts', 'control'],
    [discoveryApprovalResumeFile + '.bak', 'control'],
  ]) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
root=$1
container=stub-discovery-postgres
test_files=("$2")
docker() {
  [[ "$*" == "exec -e PGHOST=127.0.0.1 -e PGUSER=postgres -e PGDATABASE=openpc_control $container sh /local/migrate.sh "* ]] || return 97
  printf '%s\\n' "\${@: -1}"
}
${discoveryApprovalResumeMigration(runner)}
printf 'SETUP_COMPLETED\\n'
`,
        'discovery-resume-mode',
        root,
        file,
      ],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'SETUP_COMPLETED\n');
    assert.equal(await readFile(join(root, 'migrations.log'), 'utf8'), mode + '\n', file);
  }
});

test('Discovery approval RESUME focused dispatch selects exactly the existing five unconditional cases', async (t) => {
  const [runner, cases, config] = await Promise.all([
    readFile('tests/integration/identity/run-participant-readback.sh', 'utf8'),
    readFile(discoveryApprovalResumeFile, 'utf8'),
    readFile('tests/integration/identity/vitest.config.ts', 'utf8'),
  ]);
  const names = [...cases.matchAll(/^ {2}it\('([^']+)'/gmu)].map((match) => match[1]);
  assert.equal(names.length, 5);
  assert.equal(new Set(names).size, 5);
  assert.doesNotMatch(cases, /\bit\.(?:skip|todo|only|each|skipIf|runIf)\b/u);
  assert.match(config, /include: \['tests\/integration\/identity\/\*\*\/\*\.test\.ts'\]/u);
  const root = await discoveryApprovalResumeScratch(t);
  const result = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail
root=$1
shift
node() { return 97; }
${discoveryApprovalResumeSelection(runner)}
test_filter=()
pnpm() {
  [[ $# == 6 && "$*" == 'exec vitest run --config tests/integration/identity/vitest.config.ts ${discoveryApprovalResumeFile}' ]] || return 97
  printf 'SELECTED:%s\\n' "$6"
}
${discoveryApprovalResumeDispatch(runner)}
`,
      'discovery-resume-selection',
      root,
      discoveryApprovalResumeFile,
    ],
    { encoding: 'utf8', timeout: 10000 },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, `SELECTED:${discoveryApprovalResumeFile}\n`);
  assert.equal(await readFile(join(root, 'test.log'), 'utf8'), result.stdout);
});

test('Discovery approval RESUME failed execution admission prevents database allocation', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const start = runner.indexOf('openpc_require_execution database\n');
  const end = runner.indexOf('test_files=(', start);
  const allocation = runner.indexOf('docker run -d --name "$container"');
  assert(start > 0 && end > start && allocation > end);
  const result = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail
openpc_require_execution() { [[ "$*" == database ]] || return 97; return 75; }
${runner.slice(start, end)}
printf 'DATABASE_ALLOCATION_ALLOWED\\n'
`,
    ],
    { encoding: 'utf8', timeout: 10000 },
  );
  assert.equal(result.status, 75, result.stderr);
  assert.equal(result.stdout, '');
});

test('Discovery approval RESUME migration and empty-test failures remain nonzero before success', async (t) => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const root = await discoveryApprovalResumeScratch(t);
  const migration = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail
root=$1
container=stub-discovery-postgres
test_files=('${discoveryApprovalResumeFile}')
test_filter=()
docker() { return 37; }
pnpm() { printf 'DATABASE_TEST_DISPATCHED\\n'; }
node() { return 97; }
${discoveryApprovalResumeMigration(runner)}
${discoveryApprovalResumeDispatch(runner)}
printf 'QUALIFICATION_COMPLETED\\n'
`,
      'discovery-resume-migration-failure',
      root,
    ],
    { encoding: 'utf8', timeout: 10000 },
  );
  assert.equal(migration.status, 37, migration.stderr);
  assert.equal(migration.stdout, '');
  // Model Vitest's required nonzero missing/zero-test result, not a fabricated
  // successful database report. The real pipeline must preserve that status.
  const empty = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail
root=$1
test_files=('${discoveryApprovalResumeFile}')
test_filter=()
pnpm() { [[ $# == 6 ]] || return 97; return 1; }
node() { return 97; }
${discoveryApprovalResumeDispatch(runner)}
printf 'QUALIFICATION_COMPLETED\\n'
`,
      'discovery-resume-empty-selection',
      root,
    ],
    { encoding: 'utf8', timeout: 10000 },
  );
  assert.equal(empty.status, 1, empty.stderr);
  assert.equal(empty.stdout, '');
});

test('ordinary Identity CI selects the empty Control installation proof with its real database', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/runtime-fixtures/control-installation.test.mjs';
  const selections = runner.slice(runner.indexOf('test_files=('), runner.indexOf('\n)'));
  assert.ok(selections.includes(file));
  assert.match(runner, /control_mode=control\n[\s\S]*control_mode=control-installation/u);
  assert.match(runner, /export OPENPC_CONTROL_INSTALLATION_TEST_CONTAINER="\$container"/u);
  assert.match(runner, /sh \/local\/migrate\.sh "\$control_mode" > "\$root\/migrations.log"/u);
  const dispatch = runner.indexOf('node --test "${test_files[0]}"');
  assert.ok(dispatch > runner.indexOf('control_mode=control-installation'));
  assert.ok(runner.slice(runner.lastIndexOf('if [[', dispatch), dispatch).includes(file));
});

test('failed envelope signing cleanup stops owned PostgreSQL and preserves original keys', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const cleanup = runner.match(/^cleanup\(\) \{[\s\S]*?^\}/mu)?.[0];
  assert(cleanup);
  const root = await mkdtemp(
    join(process.env.OPENPC_TEST_TMP_ROOT ?? tmpdir(), 'envelope-cleanup-'),
  );
  try {
    for (const outcome of ['failed', 'passed']) {
      const directory = join(root, outcome);
      await mkdir(join(directory, 'secrets'), { recursive: true });
      await writeFile(join(directory, 'secrets', 'original'), 'fixture-key');
      const result = spawnSync(
        'bash',
        [
          '-c',
          `
root=$1
created=1
container=owned-envelope-postgres
test_files=(tests/integration/identity/postgres-envelope-proposal.test.ts)
docker() {
  case "$1" in
    logs) return 0 ;;
    inspect) echo "$root" ;;
    ps) echo "$container" ;;
    stop) echo stop >> "$root/action" ;;
    rm) echo remove >> "$root/action" ;;
    *) return 91 ;;
  esac
}
${cleanup}
test "$2" = passed
cleanup
`,
          'envelope-cleanup',
          directory,
          outcome,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(result.status, outcome === 'failed' ? 1 : 0, result.stderr);
      if (outcome === 'failed') {
        assert.equal(await readFile(join(directory, 'secrets', 'original'), 'utf8'), 'fixture-key');
        assert.equal(await readFile(join(directory, 'action'), 'utf8'), 'stop\n');
      } else
        await assert.rejects(readFile(join(directory, 'secrets', 'original')), { code: 'ENOENT' });
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('identity envelope migration orders only its exact generated key purpose prerequisite', () => {
  const create = 'CREATE TABLE "control"."identity_envelope_signing_grant" (x integer);';
  const column =
    'ALTER TABLE "control"."business_signing_key" ADD COLUMN "signing_purpose_code" smallint DEFAULT 338 NOT NULL;';
  const fk =
    'ALTER TABLE "control"."identity_envelope_signing_grant" ADD CONSTRAINT "identity_envelope_signing_grant_key_fk" FOREIGN KEY (x) REFERENCES key(x);';
  const unique =
    'ALTER TABLE "control"."business_signing_key" ADD CONSTRAINT "business_signing_key_purpose_uq" UNIQUE(x);';
  const original = [create, column, fk, unique].join('\n');
  const fixed = orderIdentityEnvelopeSigningPrerequisite(original);
  assert(fixed.indexOf(column) < fixed.indexOf(unique));
  assert(fixed.indexOf(unique) < fixed.indexOf(fk));
  assert.equal(orderIdentityEnvelopeSigningPrerequisite(fixed), fixed);
  assert.equal(
    orderIdentityEnvelopeSigningPrerequisite('unrelated migration'),
    'unrelated migration',
  );
  for (const invalid of [
    original.replace(column, ''),
    original.replace(unique, ''),
    original.replace(fk, ''),
    original + '\n' + unique,
  ])
    assert.throws(() => orderIdentityEnvelopeSigningPrerequisite(invalid), /Missing generated/u);
});

test('clean Control installation orders Discovery succession after its Identity tables and fails closed', async (t) => {
  const installer = await readFile('tests/fixtures/installation/migrate.sh', 'utf8');
  const start = installer.indexOf('    ensure_ledger\n', installer.indexOf('case "$mode" in'));
  const end = installer.indexOf('    if [ "$control_checks_reconciled" = 0 ];', start);
  assert(start > 0 && end > start);
  const root = await discoveryApprovalResumeScratch(t);
  for (const [owner, names] of [
    ['identity', ['0128_base', '0129_withdrawal', '0132_recovery', '0189_qa']],
    [
      'control-api',
      [
        '0004_remove',
        '0005_recreate',
        '0143_shared',
        '0192_withdrawal',
        '0196_base',
        '0197_runtime_discovery_credential_succession',
        '0198_smart_contract_discovery_integration',
      ],
    ],
    ['policy', ['0000_yummy_plazm']],
  ]) {
    await mkdir(join(root, owner));
    for (const name of names) await writeFile(join(root, owner, name + '.sql'), name);
  }
  const phase = installer.slice(start, end).replaceAll('/migrations/postgres', '"$root"');
  for (const fail of [
    '',
    '0132_recovery.sql',
    '0197_runtime_discovery_credential_succession.sql',
    '0198_smart_contract_discovery_integration.sql',
  ]) {
    const result = spawnSync(
      'sh',
      [
        '-c',
        `set -eu
root=$1
fail=$2
ensure_ledger() { :; }
ledger_digest() { sha256sum "$1" | cut -d ' ' -f 1; }
apply_file() {
  name=\${1##*/}
  printf 'IDENTITY|%s\\n' "$name"
  [ "$name" != "$fail" ] || return 79
}
apply_owned_file() {
  name=\${1##*/}
  printf 'CONTROL|%s\\n' "$name"
  [ "$name" != "$fail" ] || return 79
}
apply_control_recreation_pair() { printf 'CONTROL|pair\\n'; }
apply_control_shared_lifecycle_transition() { printf 'CONTROL|shared\\n'; }
${phase}
printf 'INSTALL_COMPLETED\\n'
`,
        'control-dependencies',
        root,
        fail,
      ],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.equal(result.status, fail ? 79 : 0, result.stderr);
    const lines = result.stdout.trim().split('\n');
    const discovery = lines.indexOf('CONTROL|0197_runtime_discovery_credential_succession.sql');
    if (fail === '0132_recovery.sql') assert.equal(discovery, -1);
    else {
      assert(discovery > lines.indexOf('IDENTITY|0189_qa.sql'));
      assert.equal(
        lines.filter((line) => line === 'CONTROL|0197_runtime_discovery_credential_succession.sql')
          .length,
        1,
      );
      assert(
        lines.indexOf('CONTROL|0192_withdrawal.sql') <
          lines.indexOf('IDENTITY|0129_withdrawal.sql'),
      );
    }
    const update = lines.indexOf('CONTROL|0198_smart_contract_discovery_integration.sql');
    if (fail === '0132_recovery.sql' || fail === '0197_runtime_discovery_credential_succession.sql')
      assert.equal(update, -1);
    else {
      assert(update > discovery);
      assert.equal(
        lines.filter((line) => line === 'CONTROL|0198_smart_contract_discovery_integration.sql')
          .length,
        1,
      );
    }
    assert.equal(lines.includes('INSTALL_COMPLETED'), !fail);
  }
});

test('session duration migration classifies exact legacy metadata before checks without changing expiry', () => {
  const columns = ['duration_profile', 'idle_timeout_ms', 'absolute_timeout_ms'].map(
    (name) => `ALTER TABLE "control"."session" ADD COLUMN "${name}" text;`,
  );
  const boundary =
    'ALTER TABLE "control"."session" ADD CONSTRAINT "session_duration_profile_ck" CHECK (true);';
  const original = [...columns, boundary].join('\n');
  const fixed = orderQaSessionDurationUpgrade(original);
  assert(fixed.indexOf('UPDATE "control"."session"') > fixed.indexOf(columns[2]));
  assert(fixed.indexOf('UPDATE "control"."session"') < fixed.indexOf(boundary));
  assert.equal(orderQaSessionDurationUpgrade(fixed), fixed);
  assert.equal(orderQaSessionDurationUpgrade('unrelated migration'), 'unrelated migration');
  const update = fixed.slice(
    fixed.indexOf('UPDATE "control"."session"'),
    fixed.indexOf(';', fixed.indexOf('UPDATE "control"."session"')),
  );
  const [set, where] = update.split('WHERE');
  assert.match(where, /"absolute_expires_at"="issued_at"\+interval '24 hours'/u);
  assert.match(where, /"idle_expires_at"=least/u);
  for (const field of [
    'idle_expires_at',
    'absolute_expires_at',
    'issued_at',
    'last_seen_at',
    'session_epoch',
    'state',
  ])
    assert.equal(set.includes(field), false);
  for (const invalid of [
    original.replace(columns[1], ''),
    original.replace(columns[2], ''),
    original.replace(boundary, ''),
    original + '\n' + boundary,
  ])
    assert.throws(
      () => orderQaSessionDurationUpgrade(invalid),
      /Missing generated session duration/u,
    );
});

test('envelope native invocation rejects failure and zero selection', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const start = runner.indexOf('if [ "$envelope_activation_interop" = 1 ]; then\n  test -s');
  const end = runner.indexOf('\nfi', start) + 3;
  assert(start > 0 && end > start);
  const root = await mkdtemp(
    join(process.env.OPENPC_TEST_TMP_ROOT ?? tmpdir(), 'envelope-native-dispatch-'),
  );
  try {
    await writeFile(join(root, 'fixture.json'), '{}');
    for (const outcome of ['pass', 'empty', 'fail']) {
      const result = spawnSync(
        'bash',
        [
          '-c',
          `set -euo pipefail
root=$1
envelope_activation_interop=1
export OPENPC_ENVELOPE_ACTIVATION_PUBLIC_FIXTURE="$root/fixture.json"
cargo() {
  if [ "$2" = ignored ]; then return 95; fi
  case "$native_outcome" in
    pass) echo 'test identity_envelope::tests::postgres_envelope_activation_original_wire ... ok' ;;
    empty) echo 'running 0 tests' ;;
    fail) return 19 ;;
  esac
}
native_outcome=$2
${runner.slice(start, end)}
`,
          'envelope-native',
          root,
          outcome,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(result.status === 0, outcome === 'pass', result.stderr);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

const packageDocument = JSON.parse(await readFile('package.json', 'utf8'));

test('ordinary CI explicitly runs the populated envelope proposal lifecycle and rejects failed prerequisites', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-envelope-proposal.test.ts';
  assert(runner.slice(0, runner.indexOf('if [ "$#"')).includes(file));
  assert(
    runner.includes(
      'bash "$repo/tests/integration/identity/run-participant-readback.sh" "$test_file"',
    ),
  );
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const finish = runner.indexOf('\nesac', begin) + 6;
  const start = runner.indexOf(`  ${file})`);
  const end = runner.indexOf('\n    ;;', start);
  assert(start > 0 && end > start && end < runner.indexOf('root=$(mktemp'));
  assert.match(
    runner.slice(start, end),
    /--testNamePattern 'authenticates envelope lifecycle installation inputs'/u,
  );
  assert.match(runner, /lane == identity && \$\{name%%_\*\} > 0106/u);
  assert.match(runner, /export OPENPC_ENVELOPE_PROPOSAL_CONTAINER="\$container"/u);
  const compile = runner.indexOf('cargo test -p pc-policy-core --lib --locked --offline --no-run');
  const allocation = runner.indexOf('docker run -d --name "$container"');
  const source = runner.indexOf(
    'pnpm exec vitest run --config tests/integration/identity/vitest.config.ts "${test_files[@]}"',
  );
  const consume = runner.indexOf(
    'identity_envelope::tests::postgres_envelope_activation_original_wire -- --exact --include-ignored',
  );
  assert(compile > 0 && compile < allocation && source > allocation && consume > source);
  for (let failed = 0; failed <= 3; failed++) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
      test_files=(${file})
      calls=0
      check() { calls=$((calls+1)); if [ "$calls" = "${failed}" ]; then return 19; fi; }
      pnpm() { check; }
      node() { check; }
      ${runner.slice(begin, finish)}
      test "$calls" = 3
      printf 'DATABASE_ALLOCATION_ALLOWED\\n'
    `,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('ordinary identity CI invokes populated envelope purpose upgrade after exact preflight', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-identity-envelope-signing.test.ts';
  assert(runner.slice(0, runner.indexOf('if [ "$#"')).includes(file));
  const start = runner.indexOf(`  ${file})`);
  const end = runner.indexOf('\n    ;;', start);
  assert(start > 0 && end > start && end < runner.indexOf('root=$(mktemp'));
  const preflight = runner.slice(start, end);
  assert.match(preflight, /tsc --ignoreConfig[^\n]+postgres-identity-envelope-signing\.test\.ts/u);
  assert.match(preflight, /generate:check/u);
  assert.match(preflight, /src\/identity-envelope\/signing-trust\.test\.ts/u);
  assert.match(runner, /lane == identity && \$\{name%%_\*\} > 0104/u);
  assert.match(runner, /export OPENPC_IDENTITY_ENVELOPE_UPGRADE_CONTAINER="\$container"/u);
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const finish = runner.indexOf('\nesac', begin) + '\nesac'.length;
  for (let failed = 0; failed <= 3; failed++) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
      test_files=(${file})
      calls=0
      pnpm() { calls=$((calls+1)); if [ "$calls" = "${failed}" ]; then return 19; fi; }
      ${runner.slice(begin, finish)}
      test "$calls" = 3
      printf 'DATABASE_ALLOCATION_ALLOWED\\n'
    `,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('ordinary identity CI denies Platform scope database allocation on any failed prerequisite', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-platform-envelope-scope.test.ts';
  assert(runner.slice(0, runner.indexOf('if [ "$#"')).includes(file));
  const start = runner.indexOf(`  ${file})`),
    end = runner.indexOf('\n    ;;', start);
  assert(start > 0 && end > start && end < runner.indexOf('root=$(mktemp'));
  const selected = runner.slice(start, end);
  assert.match(selected, /tsc --ignoreConfig[^\n]+postgres-platform-envelope-scope\.test\.ts/u);
  assert.match(selected, /src\/identity-envelope\/platform-scope\.test\.ts/u);
  assert.match(selected, /--testNamePattern 'authenticates Platform installation sources'/u);
  assert.match(runner, /export OPENPC_PLATFORM_SCOPE_CONTAINER="\$container"/u);
  assert.match(runner, /lane == identity && \$\{name%%_\*\} > 0105/u);
  const begin = runner.indexOf('case "${test_files[0]}" in'),
    finish = runner.indexOf('\nesac', begin) + 6;
  for (let failed = 0; failed <= 3; failed++) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
      test_files=(${file})
      calls=0
      pnpm() { calls=$((calls+1)); if [ "$calls" = "${failed}" ]; then return 19; fi; }
      ${runner.slice(begin, finish)}
      test "$calls" = 3
      printf 'DATABASE_ALLOCATION_ALLOWED\\n'
    `,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('ordinary CI invokes current local recovery profile authentication', () => {
  const command = packageDocument.scripts['test:unit'];
  assert.ok(
    command.includes(
      'node --test tests/recovery/i09-profile-auth.test.mjs tests/migration/i09-local-migration-recovery-profile.test.mjs || status=1;',
    ),
  );
});

test('ordinary CI invokes signed site input regressions and canonical security profile checks', async () => {
  assert.match(
    packageDocument.scripts['test:unit'],
    /node --import tsx --test [^;]*scripts\/operations\/installation-config\.test\.mjs/u,
  );
  assert.match(
    packageDocument.scripts['test:unit'],
    /pnpm -r --no-bail --workspace-concurrency=1/u,
  );
  const security = JSON.parse(await readFile('packages/security-kernel/package.json', 'utf8'));
  assert.match(security.scripts.test, /generate-business-transition\.mjs --check && vitest run/u);
});

test('ordinary PostgreSQL CI invokes operations generation denial and connected signed-input preflight', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  assert.match(
    runner,
    /test_files=\([\s\S]*?tests\/integration\/identity\/postgres-operations-generation\.test\.ts[\s\S]*?\n\)/u,
  );
  const start = runner.indexOf(
    'tests/integration/identity/postgres-operations-generation.test.ts)',
  );
  const end = runner.indexOf('\n    ;;', start);
  assert.ok(start > 0 && end > start && end < runner.search(/^root="?\$\(mktemp/mu));
  const preflight = runner.slice(start, end);
  assert.match(preflight, /tsc --ignoreConfig --noEmit/u);
  assert.match(preflight, /generate:check/u);
  assert.match(preflight, /site-document\.test\.ts/u);
  assert.match(preflight, /secret-resolution\.test\.ts/u);
  assert.match(preflight, /qualification-wire\.test\.ts/u);
  assert.match(preflight, /provider-retry-qualification\.test\.ts/u);
  assert.match(preflight, /notification-async\.test\.ts/u);
  assert.match(preflight, /src\/operations-configuration\/provider-retry-input\.test\.ts/u);
  assert.match(preflight, /postgres-operations-provider-retry-input\.test\.ts/u);
  assert.match(
    runner.slice(runner.indexOf('export OPENPC_I02_ADMIN_DATABASE_URL')),
    /postgres-operations-provider-retry-input\.test\.ts \| tee/u,
  );
  assert.match(preflight, /postgres-operations-provider-retry-probe-source\.test\.ts/u);
  assert.match(
    preflight,
    /rejects incomplete, mixed-format and caller-eligibility probe source references before PostgreSQL/u,
  );
  assert.match(
    runner.slice(runner.indexOf('export OPENPC_I02_ADMIN_DATABASE_URL')),
    /--testNamePattern '\^denies probe read-action writes under composed installed policies\$'/u,
  );
  assert.match(
    runner.slice(runner.indexOf('export OPENPC_I02_ADMIN_DATABASE_URL')),
    /--testNamePattern '\^verifies installed async trust on the actual scoped transaction without granting qualification\$'/u,
  );
  assert.match(preflight, /rejects missing authority\/executed-input fixture/u);
  assert.match(preflight, /installation-config\.test\.mjs/u);
  assert.match(preflight, /installation-effective-projection\.test\.mjs/u);
  assert.match(preflight, /postgres-operations-secret-binding\.test\.ts/u);
  assert.ok(
    runner
      .slice(0, runner.indexOf('if [ "$#"'))
      .includes('tests/integration/identity/postgres-operations-secret-binding.test.ts'),
  );

  assert.match(
    preflight,
    /validates actual signed operations generation inputs before PostgreSQL allocation/u,
  );
  const tail = await readFile(
    'services/control-api/src/configuration/generate-security-tail.mjs',
    'utf8',
  );
  assert.ok(
    tail.indexOf('${providerRetryQualificationRolesSql}') <
      tail.indexOf('${operationsGenerationGuardsSql}'),
  );
  assert.ok(
    tail.indexOf('${providerRetryQualificationGuardsSql}') <
      tail.indexOf('${operationsGenerationGuardsSql}'),
  );
});

test('notification runtime fault cases use independent governed exports behind real admission', async () => {
  const caller = await readFile('tests/integration/identity/postgres-evidence-kms.test.ts', 'utf8');
  const module = await readFile(
    'tests/integration/identity/notification-delivery-runtime-cases.ts',
    'utf8',
  );
  assert.match(caller, /from '\.\/notification-delivery-runtime-cases\.js'/u);
  assert.ok(
    caller.indexOf('await requireNotificationProducerGeneration(') <
      caller.indexOf("streamId: 'notification-runtime-authentication'"),
  );
  assert.match(caller, /await prepareExports\(\s*runtimeScope,/u);
  assert.match(caller, /await prepareProducerSource\(runtimeExports\[index\]!/u);
  assert.match(caller, /exerciseNotificationDeliveryRuntimeCase\(kind,/u);
  for (const name of [
    'SQL_DRAIN',
    'RECIPIENT_DRAIN',
    'START_SIGNING_UNKNOWN',
    'OUTCOME_SIGNING_UNKNOWN',
    'CONCURRENT_START',
  ]) {
    assert.ok(caller.includes(`'${name}'`));
    assert.ok(module.includes(`case '${name}'`));
  }
  assert.match(caller, /await occurrenceCases\.reopen\(\)/u);
  assert.match(
    caller,
    /Notification runtime \$\{kind\} failed; dependent preparation\/publication\/readback blocked/u,
  );
});

test('RPC retirement preflight includes distinct denial and admitted proof contracts', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const start = runner.indexOf(
    'if [[ "${test_files[0]}" == tests/integration/identity/postgres-evidence-projection-deletion.test.ts ]]',
  );
  const end = runner.indexOf('\n    fi', start);
  assert.ok(start > 0 && end > start && end < runner.search(/^root="?\$\(mktemp/mu));
  assert.match(runner.slice(start, end), /rpc-search-retirement\.test\.ts/u);
  assert.match(runner.slice(start, end), /rpc-retirement\.test\.ts/u);
});

test('the unit suite covers Kubernetes materialization and the CLI uses the resource guard', () => {
  assert.match(
    packageDocument.scripts['test:unit'],
    /node --import tsx --test [^;]*tests\/recovery\/kubernetes-materialization\.test\.mjs/,
  );
  assert.equal(
    packageDocument.scripts['materialize:kubernetes'],
    'bash scripts/maintenance/run-project.sh -- node --import tsx scripts/operations/kubernetes-materialize.mjs',
  );
});

test('ordinary PostgreSQL runner reaches joined endpoint verification through its connected preflight', async () => {
  const source = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const testFile = 'tests/integration/identity/postgres-notification-endpoint-journey.test.ts';
  assert.ok(
    source.slice(source.indexOf('test_files=('), source.indexOf('if [ "$#"')).includes(testFile),
  );
  const start = source.indexOf('  tests/integration/identity/postgres-notification-*.test.ts|');
  const preflight = source.slice(start, source.indexOf('    ;;', start));
  assert.ok(start > 0 && start < source.indexOf('scratch_parent='));
  for (const required of [
    'delivery-start-contract.test.ts',
    'notification-gateway/worker-contract.test.ts',
    'notification-verification-contract.test.ts',
    'endpoint-admission.test.ts',
    'endpoint-verification-state.test.ts',
    'endpoint-verification-provider.test.ts',
    'endpoint-repository.test.ts',
    'endpoint-verification-workflow.test.ts',
    'endpoint-verification-runtime.test.ts',
    'endpoint-http.test.ts',
    'notification-secret-recipient.test.ts',
    'notification-credential-material.test.ts',
    'notification-workload-transport.test.ts',
  ])
    assert.ok(preflight.includes(required), required);
  const begin = source.indexOf('case "${test_files[0]}" in');
  const end = source.indexOf('\nesac', begin) + '\nesac'.length;
  assert.ok(begin > 0 && end > begin && end < source.indexOf('docker run -d'));
  for (const failed of [0, 1, 2, 3, 4, 5, 6]) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
test_files=("$1")
calls=0
check() { calls=$((calls+1)); if [[ $calls == ${failed} ]]; then return 19; fi; }
node() { check; }
pnpm() { check; }
${source.slice(begin, end)}
printf 'DATABASE_ALLOCATION_ALLOWED\\n'
`,
        'notification-preflight',
        testFile,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('ordinary PostgreSQL CI reaches completion-worker cryptographic preflight before database allocation', async () => {
  const source = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-notification-completion-worker.test.ts';
  assert.ok(
    source.slice(source.indexOf('test_files=('), source.indexOf('if [ "$#"')).includes(file),
  );
  const begin = source.indexOf(`  ${file})`),
    end = source.indexOf('\n    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < source.indexOf('scratch_parent='));
  const selected = source.slice(begin, end);
  for (const check of [
    'tsc --noEmit',
    'completion-worker-installation-contract.test.ts',
    'completion-worker-installation-guards.test.ts',
    'completion-worker-installation.test.ts',
    'completion-disposition-registration.test.ts',
    'notification-gateway/codec.test.ts',
    'notification-gateway/completion-worker-contract.test.ts',
  ]) {
    assert.ok(selected.includes(check), check);
  }
  const selection = source.slice(
    source.indexOf('for test_file in'),
    source.indexOf('scratch_parent='),
  );
  assert.ok(selection.includes('postgres-evidence-kms.test.ts'));
  assert.ok(selection.includes('notification_completion_bridge=1'));
  const bridge = source.slice(source.indexOf('if [ "$notification_completion_bridge" = 1 ]; then'));
  assert.ok(
    bridge
      .slice(0, bridge.indexOf('\nfi'))
      .includes('OPENPC_NOTIFICATION_COMPLETION_TEST_KEY_FILE'),
  );
});

test('ordinary PostgreSQL CI reaches target disposition denial and schema preflight', async () => {
  const source = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-target-disposition.test.ts';
  assert.ok(
    source.slice(source.indexOf('test_files=('), source.indexOf('if [ "$#"')).includes(file),
  );
  const begin = source.indexOf(`  ${file})`),
    end = source.indexOf('\n    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < source.indexOf('scratch_parent='));
  assert.ok(source.slice(begin, end).includes(`tsc --noEmit`));
  assert.ok(source.slice(begin, end).includes(file));
  assert.match(source, /target_issuance_interop=1/);
  assert.match(
    source,
    /\[ "\$target_issuance_interop" = 1 \]; then\n {2}cargo test -p openpc-fleet-controller --lib --locked --offline \\\n {4}postgres_first_issue_ -- --include-ignored/,
  );
});

test('evidence contracts fail closed before database allocation and unrelated scenarios skip them', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const start = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', start) + '\nesac'.length;
  assert.ok(start > 0 && end > start);
  assert.ok(end < runner.indexOf('\nroot=$(mktemp'));
  assert.ok(end < runner.indexOf('\ndocker run'));
  const preflight = runner.slice(start, end);
  assert.match(preflight, /generate-business-transition\.mjs --check/u);
  assert.match(preflight, /src\/db\/function-grants\.test\.ts/u);
  assert.match(preflight, /src\/evidence\/hold-contracts\.test\.ts/u);
  assert.match(preflight, /src\/evidence\/deletion-business-state\.test\.ts/u);
  assert.match(preflight, /validates exact evidence signing inputs before database allocation/u);
  assert.match(preflight, /src\/evidence-export\/codec\.test\.ts/u);
  assert.match(preflight, /src\/evidence\/export-producer-installation\.test\.ts/u);
  assert.match(preflight, /src\/notifications\/source-reader\.test\.ts/u);
  assert.match(
    preflight,
    /pnpm exec tsc [^\n]*tests\/integration\/identity\/postgres-evidence-export\.test\.ts/u,
  );
  assert.match(
    await readFile('tests/integration/identity/postgres-evidence-export.test.ts', 'utf8'),
    /await assertNotificationSourceReadbackCases\(\{/u,
  );
  assert.match(
    await readFile('tests/integration/identity/postgres-evidence-export.test.ts', 'utf8'),
    /await assertExportCompletionPreparationCases\(admin, workerPool, scope, exportId,\s*\{\s*participantId: foreign\.participantId,\s*privacyDomainId: foreign\.privacyDomainId,/u,
  );
  assert.match(preflight, /tests\/integration\/policy\/approval-candidate-contract\.test\.ts/u);
  for (const scenario of [
    'evidence-holds',
    'evidence-deletion',
    'evidence-deletion-eligibility',
    'evidence-projection-deletion',
    'retention-policy',
    'evidence-export',
    'evidence-protected',
    'evidence-raw-deletion',
    'evidence-remote-archive',
    'evidence-protected-remote-archive',
    'evidence-remote-runtime',
    'evidence-remote-upgrade',
    'role-journey',
  ]) {
    const checkCount =
      scenario === 'evidence-export'
        ? 7
        : scenario === 'evidence-projection-deletion'
          ? 6
          : scenario.includes('remote')
            ? 6
            : [
                  'evidence-protected',
                  'evidence-raw-deletion',
                  'evidence-projection-deletion',
                  'evidence-export',
                ].includes(scenario)
              ? 5
              : 4;
    for (let failedStep = 0; failedStep <= checkCount; failedStep += 1) {
      const result = spawnSync(
        'bash',
        [
          '-c',
          `set -euo pipefail
test_files=(tests/integration/identity/postgres-${scenario}.test.ts)
step=0
check() { step=$((step + 1)); printf 'check=%s\\n' "$step"; [[ $step != ${failedStep} ]]; }
node() { check; }
pnpm() { check; }
${preflight}
printf 'database-dispatch\\n'
`,
        ],
        { encoding: 'utf8' },
      );
      const applicable = scenario !== 'role-journey';
      assert.equal(result.status, applicable && failedStep !== 0 ? 1 : 0, result.stderr);
      if (applicable && failedStep !== 0) {
        assert.doesNotMatch(result.stdout, /event=passed|database-dispatch/u);
        assert.equal((result.stdout.match(/check=/gu) ?? []).length, failedStep);
      } else if (applicable) {
        assert.ok(
          result.stdout.includes(`check=${checkCount}\nOPENPC_IDENTITY_PREFLIGHT|event=passed`),
        );
      } else {
        assert.equal(result.stdout, 'database-dispatch\n');
      }
    }
  }
});

test('remote upgrade initializes the actual predecessor and blocks dispatch on installer failure', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  assert.match(
    runner,
    / {2}tests\/integration\/identity\/postgres-evidence-remote-upgrade\.test\.ts\n/u,
  );
  const start = runner.indexOf(
    'if [[ "${test_files[0]}" == tests/integration/identity/postgres-evidence-remote-upgrade.test.ts',
  );
  const end = runner.indexOf('\ndocker exec -i', start);
  assert.ok(start > 0 && end > start);
  const fixture = await mkdtemp(
    join(process.env.OPENPC_TEST_TMP_ROOT ?? '/tmp', 'remote-upgrade-invocation-'),
  );
  try {
    for (const lane of ['identity', 'policy', 'control-api']) {
      await mkdir(join(fixture, 'migrations/postgres', lane), { recursive: true });
      await writeFile(
        join(fixture, 'migrations/postgres', lane, '0000_initial.sql'),
        'select 1;\n',
      );
    }
    await writeFile(
      join(fixture, 'migrations/postgres/control-api/0081_deployment_projection_fence.sql'),
      'select 81;\n',
    );
    await writeFile(
      join(fixture, 'migrations/postgres/control-api/0082_remote_archive_attempt.sql'),
      'select 82;\n',
    );
    for (const failed of [false, true]) {
      const root = join(fixture, failed ? 'failure' : 'pass');
      await mkdir(root);
      const result = spawnSync(
        'bash',
        [
          '-c',
          `set -euo pipefail
repo="$1"
OPENPC_TEST_MIGRATION_ROOT="$1"
root="$2"
container=owned-test-database
test_files=(tests/integration/identity/postgres-evidence-remote-upgrade.test.ts)
docker() { printf '%s\\n' "$*"; return ${failed ? 1 : 0}; }
${runner.slice(start, end)}
printf 'journey-dispatch\\n'
`,
          'bash',
          fixture,
          root,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(result.status, failed ? 1 : 0, result.stderr);
      assert.equal(result.stdout.includes('journey-dispatch'), !failed);
      assert.equal(
        await readFile(
          join(root, 'predecessor/control-api/0081_deployment_projection_fence.sql'),
          'utf8',
        ),
        'select 81;\n',
      );
      await assert.rejects(
        readFile(join(root, 'predecessor/control-api/0082_remote_archive_attempt.sql')),
        { code: 'ENOENT' },
      );
      const log = await readFile(join(root, 'migrations.log'), 'utf8');
      assert.match(log, /--memory 128m --memory-swap 128m/u);
      assert.ok(log.includes(`${root}/predecessor:/migrations/postgres:ro`));
      assert.match(log, /sh \/local\/migrate\.sh control/u);
    }
  } finally {
    await rm(fixture, { recursive: true, force: true });
  }
});

test('ordinary admin-web tests partition server contracts from browser components without a coverage gap', async () => {
  const { default: configuration } = await import('../../../apps/admin-web/vitest.config.ts');
  const { configDefaults } = await import('vitest/config');
  const [server, browser] = configuration.test.projects;
  assert.equal(server.test.environment, 'node');
  assert.deepEqual(server.test.include, ['app/api/v1/ui/*.test.ts']);
  assert.equal(browser.test.environment, 'jsdom');
  assert.equal(browser.test.include, undefined);
  assert.deepEqual(browser.test.exclude, [...configDefaults.exclude, ...server.test.include]);
  assert.deepEqual(browser.test.setupFiles, ['./test/setup.ts']);
});

test('runtime CI executes the Fleet source resolver against installed database roles', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  assert.match(runner, /\n {2}source-policy-compilation\n/);
  assert.match(runner, /--profile database --memory-gib 8 --peak-disk-gib 40 --reuse/);
  assert.match(
    runner,
    /postgres_source_policy_resolution_with_initial_reference_rows -- --include-ignored/,
  );
  assert.match(runner, /openpc_local_control_worker:/);
  assert.match(
    runner,
    /postgres_cigl_claim_defers_only_unclaimed_lifecycle_contention -- --include-ignored/,
  );
  assert.match(
    runner,
    /postgres_publication_observation_defers_lifecycle_before_source_or_effect -- --include-ignored/,
  );
});

test('ordinary identity CI executes the durable remote archive journal against PostgreSQL', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  assert.match(runner, /tests\/integration\/identity\/postgres-evidence-remote-archive\.test\.ts/u);
});

test('ordinary identity CI checks store-retirement contracts before its scoped PostgreSQL owner', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const testFile = 'tests/integration/identity/postgres-evidence-store-retirement.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(testFile));
  const preflight = runner.indexOf('src/evidence/store-retirement-business-state.test.ts');
  assert.ok(preflight > 0 && preflight < runner.indexOf('docker run -d'));
  assert.ok(runner.includes('src/evidence/store-retirement-wire.test.ts'));
  assert.ok(runner.includes('src/evidence/store-retirement-preflight.test.ts'));
  assert.ok(runner.includes('src/evidence/store-retirement-selection.test.ts'));
  assert.ok(runner.includes('src/evidence/store-retirement-contracts.test.ts'));
  assert.ok(runner.includes('src/evidence/store-retirement-dispatcher.test.ts'));
  assert.ok(runner.includes('src/evidence/store-retirement-installation.test.ts'));
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const contract = runner.slice(begin, runner.indexOf('\nesac', begin) + '\nesac'.length);
  for (const failed of [0, 1, 2, 3, 4, 5]) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
      test_files=(${testFile})
      calls=0
      check() { calls=$((calls+1)); if [ "$calls" = "${failed}" ]; then return 19; fi; }
      node() { check; }
      pnpm() { check; }
      ${contract}
      printf 'DATABASE_ALLOCATION_ALLOWED\\n'`,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('ordinary identity CI executes the mounted remote archive worker', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const journey = await readFile(
    'tests/integration/identity/postgres-evidence-remote-runtime.test.ts',
    'utf8',
  );
  assert.ok(runner.includes('tests/integration/identity/postgres-evidence-remote-runtime.test.ts'));
  assert.ok(journey.includes("'src/evidence/runtime.ts'"));
  assert.ok(journey.includes('trust.runtimeConfiguration'));
  assert.ok(journey.includes("'REMOTE_INTERFACE_VERIFIED'"));
});

test('ordinary identity CI executes migrated protected remote source predicates', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const generator = await readFile(
    'services/control-api/src/configuration/generate-security-tail.mjs',
    'utf8',
  );
  assert.ok(
    runner.includes(
      'tests/integration/identity/postgres-evidence-protected-remote-archive.test.ts',
    ),
  );
  assert.ok(generator.includes('${protectedRemoteArchiveSourceSql}'));
});

test('portable CI executes module behavior while authenticated bytes stay separately qualified', () => {
  assert.match(packageDocument.scripts?.test, /test:unit.*test:resources/);
  const portable = packageDocument.scripts?.['test:unit'];
  const qualified = packageDocument.scripts?.['test:c17'];
  assert.equal(typeof portable, 'string');
  assert.match(portable, /test:portable:ui-shell/);
  assert.match(portable, /test:portable:policy/);
  assert.match(portable, /test:portable:modules/);
  assert.match(
    packageDocument.scripts?.['test:portable:modules'],
    /tests\/conformance\/modules\/portable\.vitest\.config\.ts/,
  );
  assert.equal(typeof qualified, 'string');
  assert.match(qualified, /tests\/conformance\/modules\/vitest\.config\.ts/);
});

test('ordinary tests continue independent suites and retain an earlier failure', async () => {
  const parent = resolve(process.env.OPENPC_TEST_TMP_ROOT ?? tmpdir());
  await mkdir(parent, { recursive: true });
  const root = await mkdtemp(join(parent, 'openpc-unit-dispatch-'));
  try {
    const calls = join(root, 'calls');
    await writeFile(
      join(root, 'bash'),
      `#!/usr/bin/bash
if [[ "$1" == scripts/maintenance/run-project.sh ]]; then
  shift
  while [[ "$1" != -- ]]; do shift; done
  shift
  exec "$@"
fi
exec /usr/bin/bash "$@"
`,
      { mode: 0o700 },
    );
    const helper = `#!/usr/bin/bash
printf '%s|%s\\n' "$(basename "$0")" "$*" >> "$OPENPC_TEST_INVOCATIONS"
if [[ "$*" == 'run test:unit' || "$*" == '-r '* ]]; then exit 29; fi
exit 0
`;
    for (const name of ['pnpm', 'node']) await writeFile(join(root, name), helper, { mode: 0o700 });
    for (const script of ['test', 'test:unit']) {
      const result = spawnSync('/usr/bin/bash', ['-c', packageDocument.scripts[script]], {
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${root}:${process.env.PATH}`,
          OPENPC_TEST_INVOCATIONS: calls,
        },
        timeout: 10_000,
      });
      assert.equal(result.error, undefined);
      assert.equal(result.status, 1, result.stderr);
    }
    const executed = await readFile(calls, 'utf8');
    for (const suite of [
      'test:resources',
      'test:portable:ui-shell',
      'test:portable:modules',
      'test:portable:policy',
    ])
      assert.ok(executed.includes(`run ${suite}`), suite);
    assert.match(executed, /-r --no-bail --workspace-concurrency=1/);
    assert.match(executed, /node\|--test tests\/integration\/ci\/invocation\.test\.mjs/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('ordinary identity CI restores quiesced current-schema remote custody and resumes only the restored owner', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-evidence-remote-restore.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const test = await readFile(path, 'utf8');
  const owner = await readFile(
    'tests/integration/identity/control-database-recovery-fixture.ts',
    'utf8',
  );
  assert.ok(test.includes('controlDatabaseRecoveryFixture'));
  assert.match(owner, /'pg_dump',\s*'-Fc'/u);
  assert.ok(owner.includes("'pg_restore'"));
  assert.ok(owner.includes("'--single-transaction'"));
  assert.ok(owner.includes('allow_connections false'));
  assert.ok(owner.includes("where datname='openpc_control'"));
  assert.ok(test.includes('await recovery.restore()'));
  assert.ok(test.includes('await reopened.forScope(scope).exportNext()'));
});

test('ordinary work-item CI runs connected contracts before allocating PostgreSQL and fails closed', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  for (const name of [
    'postgres-work-item-receipt-contract.test.ts',
    'postgres-work-item-journey.test.ts',
  ])
    assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(name));
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', begin) + '\nesac'.length;
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.ok(preflight.includes('src/configuration/persistence/business-state/work-item.test.ts'));
  assert.ok(preflight.includes('src/db/function-grants.test.ts'));
  for (const failed of [0, 1, 2, 3]) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
      test_files=(tests/integration/identity/postgres-work-item-journey.test.ts)
      calls=0
      check() { calls=$((calls+1)); if [ "$calls" = "$1" ]; then return 19; fi; }
      node() { check ${failed}; }
      pnpm() { check ${failed}; }
      ${preflight}
      printf 'DATABASE_ALLOCATION_ALLOWED\\n'
    `,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
    assert.equal(result.stdout.includes('event=passed'), failed === 0);
  }
});

test('installed secret recipient CI rejects failed connected contracts before PostgreSQL allocation', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', begin) + '\nesac'.length;
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  for (const name of ['recipient', 'delivery']) {
    const file = `tests/integration/identity/postgres-secret-${name}.test.ts`;
    assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(file));
    for (const failed of name === 'delivery' ? [0, 1, 2, 3, 4, 5] : [0, 1]) {
      const result = spawnSync(
        'bash',
        [
          '-c',
          `set -euo pipefail
        test_files=(${file})
        calls=0
        check() { calls=$((calls+1)); if [ "$calls" = "${failed}" ]; then return 19; fi; }
        pnpm() { check; }
        node() { check; }
        ${preflight}
        printf 'DATABASE_ALLOCATION_ALLOWED\\n'
      `,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(result.status, failed ? 19 : 0, result.stderr);
      assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
    }
  }
  assert.ok(runner.includes('--profile database --external-memory-gib 1.5 --reuse -- true'));
  assert.ok(runner.includes('secret_consumer_interop=1'));
  assert.ok(
    runner.includes(
      'if [[ "$snapshot_interop" = 1 || "$secret_consumer_interop" = 1 ]]; then\n  # Real isolated candidate store',
    ),
  );
});

test('the unit suite runs installation configuration checks with the TypeScript loader', () => {
  assert.match(
    packageDocument.scripts['test:unit'],
    /node --import tsx --test (?:[\w./-]+\.mjs )*scripts\/operations\/installation-config\.test\.mjs scripts\/operations\/installation-effective-projection\.test\.mjs scripts\/operations\/installation-preflight\.test\.mjs scripts\/operations\/test-secret-provider\.test\.mjs scripts\/operations\/test-fact-secret-mount\.test\.mjs scripts\/operations\/test-fact-secret-delivery\.test\.mjs tests\/recovery\/kubernetes-materialization\.test\.mjs \|\| status=1/u,
  );
  assert.match(packageDocument.scripts['test:unit'], /exit "\$status"/u);
});

test('Fact consumer CI fails closed before database allocation on every connected preflight', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const name = 'tests/integration/identity/postgres-evidence-fact-delivery.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(name));
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', begin) + '\nesac'.length;
  const preflight = runner.slice(begin, end);
  assert.ok(preflight.includes('src/evidence/fact-delivery-contract.test.ts'));
  assert.ok(preflight.includes('src/fact-consumer/profile.test.ts'));
  for (const failed of [0, 1, 2, 3, 4, 5, 6]) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
  test_files=(${name})
  calls=0
  check() { calls=$((calls+1)); if [ "$calls" = "$1" ]; then return 19; fi; }
  node() { check ${failed}; }
  pnpm() { check ${failed}; }
  ${preflight}
  printf 'DATABASE_ALLOCATION_ALLOWED\\n'
  `,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('ordinary notification CI runs connected contracts before allocating PostgreSQL and fails closed', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  for (const name of [
    'postgres-notification-receipt-contract.test.ts',
    'postgres-notification-journey.test.ts',
    'postgres-notification-endpoint-journey.test.ts',
  ])
    assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(name));
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', begin) + '\nesac'.length;
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.ok(preflight.includes('src/notifications/business-state.test.ts'));
  assert.ok(preflight.includes('src/notifications/gateway-contracts.test.ts'));
  assert.ok(preflight.includes('src/notifications/endpoint-binding.test.ts'));
  assert.ok(preflight.includes('src/notifications/endpoint-business-state.test.ts'));
  assert.ok(preflight.includes('src/notifications/endpoint-owner-contract.test.ts'));
  assert.ok(preflight.includes('src/notification-gateway/codec.test.ts'));
  assert.ok(preflight.includes('src/notification-gateway/worker-contract.test.ts'));
  assert.ok(preflight.includes('src/db/function-grants.test.ts'));
  assert.ok(preflight.includes('src/notifications/routing-installation-contract.test.ts'));
  assert.ok(preflight.includes('src/notifications/template-renderer.test.ts'));
  assert.ok(preflight.includes('notification-routing-installation-cases.ts'));
  for (const [file, count] of [
    ['postgres-notification-journey.test.ts', 4],
    ['postgres-notification-endpoint-journey.test.ts', 7],
  ]) {
    for (let failed = 0; failed <= count; failed++) {
      const result = spawnSync(
        'bash',
        [
          '-c',
          `set -euo pipefail
      test_files=(tests/integration/identity/${file})
      calls=0
      check() { calls=$((calls+1)); if [ "$calls" = "$1" ]; then return 19; fi; }
      node() { check ${failed}; }
      pnpm() { check ${failed}; }
      ${preflight}
      printf 'DATABASE_ALLOCATION_ALLOWED\\n'
    `,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
      assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
      assert.equal(result.stdout.includes('event=passed'), failed === 0);
    }
  }
});

test('ordinary CI executes notification gateway TLS with its real database prerequisite', async () => {
  const file = 'tests/integration/runtime-fixtures/notification-gateway-fixture.test.mjs';
  assert.ok(!packageDocument.scripts['test:unit'].includes(file));
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  assert.ok(
    runner.slice(runner.indexOf('test_files=('), runner.indexOf('if [ "$#"')).includes(file),
  );
  assert.ok(runner.includes('node --import tsx --test "${test_files[0]}"'));
});

test('Fact PostgreSQL readiness waits for the final TCP server, not the temporary bootstrap socket', async () => {
  const runner = await readFile('tests/integration/facts/run-postgres18-gate3-proof.sh', 'utf8');
  const start = runner.indexOf('for _ in $(seq 1 60); do');
  const end = runner.indexOf('\nphase=migrations', start);
  assert.ok(start > 0 && end > start);
  const result = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail
    container_name=fixture
    probes=0
    docker() {
      [[ $* == 'exec fixture pg_isready -h 127.0.0.1 -U postgres -d openpc_facts' ]] || return 22
      probes=$((probes+1))
      [[ $probes -ge 2 ]]
    }
    sleep() { :; }
    ${runner.slice(start, end)}
    [[ $probes == 3 ]]
  `,
    ],
    { encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.ok(runner.includes('FACT_STORE_DIAGNOSTICS|phase=%s|path=%s'));
});

test('Fleet admission is included in ordinary database CI and its preflight fails closed', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const name = 'tests/integration/identity/postgres-fleet-fact-admission.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(name));
  assert.ok(
    runner
      .slice(0, runner.indexOf('if [ "$#"'))
      .includes('tests/integration/identity/postgres-fact-consumer-profile.test.ts'),
  );
  const start = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', start) + '\nesac'.length;
  assert.ok(runner.slice(start, end).includes('src/fact-consumer/profile.test.ts'));
  assert.ok(runner.slice(start, end).includes('src/evidence/fact-failure-source.test.ts'));
  for (const failed of [0, 1, 2, 3, 4]) {
    const result = spawnSync(
      'bash',
      [
        '-c',
        `set -euo pipefail
      test_files=(${name})
      calls=0
      check() { calls=$((calls+1)); if [[ $calls == ${failed} ]]; then return 19; fi; }
      node() { check; }
      pnpm() { check; }
      ${runner.slice(start, end)}
      echo DATABASE_ALLOCATION_ALLOWED
    `,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, failed === 0 ? 0 : 19, result.stderr);
    assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 0);
  }
});

test('Fleet native profile verifier compilation blocks database allocation on failure', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const start = runner.indexOf(
    'if [ "$snapshot_interop" = 1 ] || [ "$fleet_profile_interop" = 1 ]; then',
  );
  const end = runner.indexOf('\nmkdir "$root/secrets"', start);
  assert.ok(start > 0 && end > start);
  const scratch = resolve(process.env.OPENPC_TEST_TMP_ROOT ?? tmpdir());
  await mkdir(scratch, { recursive: true });
  const root = await mkdtemp(join(scratch, 'fleet-profile-dispatch-'));
  try {
    for (const failed of ['none', 'compile', 'native']) {
      const result = spawnSync(
        'bash',
        [
          '-c',
          `set -euo pipefail
root=$1
snapshot_interop=0
fleet_profile_interop=1
cargo() {
  [[ $* == 'test -p openpc-fact-service --lib --locked --offline --no-run --message-format=json' ]] || return 23
  if [[ ${failed === 'compile' ? 1 : 0} == 1 ]]; then return 19; fi
  printf '%s\\n' '{"reason":"compiler-artifact","target":{"name":"openpc_fact_service"},"profile":{"test":true},"executable":"/owned/native-profile-test"}'
}
pnpm() {
  [[ $* == *'src/fact-consumer/profile.test.ts src/fact-consumer/failure.test.ts --testNamePattern=native (failure|profile) wire interoperability' ]] || return 23
  [[ $OPENPC_FACT_WORKLOAD_TEST_BINARY == /owned/native-profile-test ]] || return 23
  if [[ ${failed === 'native' ? 1 : 0} == 1 ]]; then return 19; fi
}
${runner.slice(start, end)}
[[ $OPENPC_FACT_WORKLOAD_TEST_BINARY == /owned/native-profile-test ]]
echo DATABASE_ALLOCATION_ALLOWED
`,
          'fleet-profile-dispatch',
          root,
        ],
        { encoding: 'utf8' },
      );
      assert.equal(result.status, failed === 'none' ? 0 : 19, result.stderr);
      assert.equal(result.stdout.includes('DATABASE_ALLOCATION_ALLOWED'), failed === 'none');
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('notification gateway TLS dispatch requires the real I02 database owner', async (t) => {
  const root = await mkdtemp(join(process.env.OPENPC_PNC_TMP_ROOT, 'notification-dispatch-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/runtime-fixtures/notification-gateway-fixture.test.mjs';
  assert.ok(!packageDocument.scripts['test:unit'].includes(file));
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(file));
  const start = runner.indexOf(
    'if [[ "${test_files[0]}" == tests/integration/runtime-fixtures/control-installation.test.mjs ',
    runner.indexOf('export OPENPC_I02_RUNTIME_DATABASE_URL='),
  );
  const end = runner.indexOf('\n# Initial trust verification', start);
  assert.ok(start > runner.indexOf('export OPENPC_I02_RUNTIME_DATABASE_URL='));
  assert.ok(end > start);
  const result = spawnSync(
    'bash',
    [
      '-c',
      `set -euo pipefail
test_files=("$1")
root="$2"
node() { printf '%s\\n' "$*"; }
pnpm() { return 97; }
${runner.slice(start, end)}
`,
      'notification-dispatch',
      file,
      root,
    ],
    { encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), '--import tsx --test ' + file);
});

test('Fact candidate lifecycle stays on the real Identity interoperability path', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const caller = await readFile(
    'tests/integration/identity/postgres-runtime-snapshot.test.ts',
    'utf8',
  );
  const native = await readFile('services/fact-service/src/workload_authority/tests.rs', 'utf8');
  assert.ok(runner.includes('tests/integration/identity/postgres-runtime-snapshot.test.ts'));
  assert.ok(runner.includes('sh /local/migrate.sh candidate_index'));
  assert.ok(runner.includes('export OPENPC_FACT_CANDIDATE_SESSION_TEST_URL='));
  assert.ok(
    caller.includes(
      'workload_authority::tests::installed_mtls_identity_requires_current_scoped_fact_permission',
    ),
  );
  assert.ok(native.includes('assert_installed_connection_lifecycle('));
});

test('ordinary evidence KMS CI checks contracts before isolated PostgreSQL recovery', async () => {
  const tail = await readFile(
    'services/control-api/src/configuration/generate-security-tail.mjs',
    'utf8',
  );
  assert.ok(tail.includes('verifyConditionCases(migrationSql);'));
  assert.ok(
    tail.indexOf('verifyConditionCases(migrationSql);') <
      tail.indexOf('await writeFile(path, migrationSql'),
  );
  assert.ok(
    tail.indexOf('${evidenceKmsPreparationGuardsSql}') <
      tail.indexOf('${evidenceKmsReceiptGuardsSql}'),
  );
  assert.ok(
    tail.indexOf('${notificationKeyCustodyGuardsSql}') >
      tail.indexOf('${evidenceKmsReceiptGuardsSql}'),
  );
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-evidence-kms.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(file));
  const start = runner.indexOf(`  ${file})`);
  const end = runner.indexOf('    ;;', start);
  assert.ok(start >= 0 && end > start);
  const preflight = runner.slice(start, end);
  for (const name of [
    'src/evidence-kms/codec.test.ts',
    'src/notification-gateway/codec.test.ts',
    'src/notification-gateway/worker-contract.test.ts',
    'src/domain/evidence-key-recipient.test.ts',
    'src/domain/notification-receipt-provider.test.ts',
    'src/domain/notification-cancellation-receipt-provider.test.ts',
    'src/domain/notification-outcome-receipt-provider.test.ts',
    'src/domain/notification-completion-worker.test.ts',
    'src/domain/notification-completion-disposition-provider.test.ts',
    'src/notifications/completion-disposition-publication.test.ts',
    'src/notifications/completion-disposition-registration.test.ts',
    'src/domain/http-notification-receipt-provider.test.ts',
    'src/notifications/receipt-signer-installation.test.ts',
    'src/notifications/delivery-failure-work-contract.test.ts',
    'src/notifications/delivery-cancellation-contract.test.ts',
    'src/notifications/delivery-outcome-contract.test.ts',
    'src/notifications/delivery-outcome-state.test.ts',
    'src/notifications/delivery-outcome-runtime.test.ts',
    'src/notifications/delivery-outcome-guards.test.ts',
    'src/notifications/delivery-cancellation-state.test.ts',
    'src/notifications/receipt-signer-guards.test.ts',
    'src/notifications/delivery-runtime.test.ts',
    'src/notifications/packaged-delivery-runtime.test.ts',
    'src/notifications/async-admission.test.ts',
    'src/operations-configuration/notification-async.test.ts',
    'src/notifications/delivery-material-context.test.ts',
    'src/notifications/delivery-material.test.ts',
    'src/notifications/delivery-provider.test.ts',
    'src/notifications/gateway-adapter.test.ts',
    'src/notifications/gateway-contracts.test.ts',
    'src/notifications/delivery-signing-contract.test.ts',
    'src/notifications/delivery-signing-state.test.ts',
    'src/notifications/delivery-signing-runtime.test.ts',
    'src/notifications/delivery-signing-guards.test.ts',
    'src/notifications/delivery-start-atomic.test.ts',
    'src/notifications/delivery-dispatch-state.test.ts',
    'src/notifications/delivery-dispatch-guards.test.ts',
    'src/notifications/delivery-start-atomic-guards.test.ts',
    'src/evidence/kms-contracts.test.ts',
    'src/evidence/kms-state.test.ts',
    'src/evidence/notification-payload-crypto.test.ts',
    'src/evidence/notification-key-custody.test.ts',
    'src/evidence/notification-payload-retirement-source.test.ts',
    'src/evidence/notification-payload-reader.test.ts',
    'src/notifications/routing-installation-contract.test.ts',
    'src/notifications/template-renderer.test.ts',
    'src/notifications/delivery-start-state.test.ts',
    'src/notifications/delivery-start-guards.test.ts',
    'src/notifications/delivery-start-preparation.test.ts',
    'src/notifications/delivery-start-preparation-guards.test.ts',
    'src/notifications/delivery-adapter-context.test.ts',
    'src/notifications/delivery-policy.test.ts',
  ])
    assert.ok(preflight.includes(name));
  assert.ok(preflight.includes('pnpm exec tsc'));
  assert.ok(!preflight.includes('|| true'));
  const migration = await readFile(
    join(migrationSources(), 'control-api/0118_notification_key_custody.sql'),
    'utf8',
  );
  const referenceGrant = migration.indexOf(
    'GRANT REFERENCES(participant_id,privacy_domain_id,key_id)',
  );
  const referenceUse = migration.indexOf('ADD CONSTRAINT "notification_key_ciphertext_wrapped_fk"');
  const referenceRevoke = migration.indexOf(
    'REVOKE ALL ON control.evidence_kms_attempt,control.evidence_wrapped_key,control.evidence_kms_exchange FROM openpc_control_owner',
  );
  assert.ok(referenceGrant >= 0 && referenceGrant < referenceUse && referenceUse < referenceRevoke);
  const scenario = await readFile(file, 'utf8');
  assert.ok(scenario.includes('controlDatabaseRecoveryFixture'));
  assert.ok(scenario.includes('await recovery.restore()'));
  assert.ok(scenario.includes('assertNotificationKeyCustodyCases'));
  assert.ok(scenario.includes('prepareNotificationKeyExports'));
  assert.ok(scenario.includes('prepareNotificationKeyRouting'));
  assert.ok(scenario.includes('assertNotificationPayloadReadCases'));
});

test('notification database admission preflight includes historical STARTED transition integrity', async () => {
  const source = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const begin = source.indexOf('tests/integration/identity/postgres-notification-*.test.ts|');
  const end = source.indexOf(';;', begin);
  assert.ok(begin > 0 && end > begin);
  assert.ok(
    source.slice(begin, end).includes('src/notifications/delivery-start-transition.test.ts'),
  );
});

test('ordinary identity CI exercises runtime artifact producer and disposition contention', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-runtime-artifact-fence.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf('case "${test_files[0]}" in');
  const end = runner.indexOf('\nesac', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  assert.match(
    runner.slice(begin, end),
    /pnpm exec tsc[^\n]+postgres-runtime-artifact-fence\.test\.ts/u,
  );
});

test('ordinary identity CI checks runtime artifact source custody under its real database roles', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-runtime-artifact-source.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf(`  ${path})`);
  const end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  assert.match(
    runner.slice(begin, end),
    /pnpm exec tsc[^\n]+postgres-runtime-artifact-source\.test\.ts/u,
  );
  assert.match(runner.slice(begin, end), /cargo test[^\n]+runtime_artifact_source/u);
  assert.match(
    runner.slice(begin, end),
    /cargo test[^\n]+physical_retirement_consumes_real_typescript_profile_cose_trust_state_and_event/u,
  );
  for (const required of [
    'src/evidence/runtime-artifact-disposition-state.test.ts',
    'src/configuration/problem.test.ts',
    'src/db/function-grants.test.ts',
    'validates source-disposition request inputs before database allocation|classifies only exact runtime-source producer contention',
  ])
    assert.ok(
      runner.slice(begin, end).includes(required),
      `Missing connected source preflight: ${required}`,
    );
  assert.ok(
    runner.includes(
      'runtime_artifact_source::postgres_tests:: -- --include-ignored --test-threads=1',
    ),
  );
  const native = await readFile(
    'services/fleet-controller/src/runtime_artifact_source/disposition.rs',
    'utf8',
  );
  const installed = await readFile(
    'services/fleet-controller/src/runtime_artifact_source/postgres_tests.rs',
    'utf8',
  );
  assert.ok(native.includes('fn source_denial_wire_matches_control_consumer()'));
  assert.ok(native.includes('tests/integration/identity/runtime-artifact-denial-wire.mjs'));
  assert.ok(installed.includes('fn postgres_source_denial_wire_matches_control_consumer()'));
  assert.ok(installed.includes('super::disposition::tests::control_wire(true)'));
  const admission = runner.indexOf(
    'if [[ "$test_file" == tests/integration/identity/postgres-runtime-artifact-source.test.ts ]]',
  );
  assert.ok(admission > 0 && admission < runner.indexOf('docker run -d'));
  assert.match(
    runner.slice(admission, runner.indexOf('\n  fi', admission)),
    /--memory-gib 8 --peak-disk-gib 40 --reuse/u,
  );
});

test('ordinary identity CI dispatches runtime artifact observation and checks its connected contracts before PostgreSQL', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-runtime-artifact-references.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf(
    '  tests/integration/identity/postgres-runtime-artifact-references.test.ts)',
  );
  const end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.match(preflight, /pnpm exec tsc[^\n]+postgres-runtime-artifact-references\.test\.ts/u);
  assert.ok(preflight.includes('src/evidence/runtime-artifact-references.test.ts'));
  assert.ok(preflight.includes('src/evidence/runtime-artifact-archive-contract.test.ts'));
});

test('notification PostgreSQL dispatch verifies shared native outbox proof branches before allocation', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const begin = runner.indexOf('owner=notification-contracts');
  const end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  assert.ok(runner.slice(begin, end).includes('src/db/notification-outbox-dispatch.test.ts'));
  for (const test of [
    'src/notifications/delivery-outcome-publication-contract.test.ts',
    'src/notifications/delivery-outcome-publication.test.ts',
    'src/notifications/delivery-outcome-publication-guards.test.ts',
    'src/notifications/delivery-outcome-publication-shared.test.ts',
    'src/evidence/notification-outcome-source.test.ts',
  ])
    assert.ok(runner.slice(begin, end).includes(test));
  assert.ok(
    runner
      .slice(0, runner.indexOf('if [ "$#"'))
      .includes('tests/integration/identity/postgres-notification-delivery-publication.test.ts'),
  );
});

test('ordinary identity CI dispatches runtime artifact custody with connected input guards before PostgreSQL', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-runtime-artifact-custody.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf(`  ${path})`),
    end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.match(preflight, /pnpm exec tsc[^\n]+postgres-runtime-artifact-custody\.test\.ts/u);
  for (const name of [
    'runtime-artifact-archive-contract',
    'runtime-artifact-archive-custody',
    'runtime-artifact-archive-guards',
    'runtime-artifact-retirement',
    'runtime-artifact-retirement-guards',
  ])
    assert.ok(preflight.includes(`src/evidence/${name}.test.ts`));
  assert.ok(preflight.includes('src/evidence/candidate-archive/source.test.ts'));
});

test('ordinary identity CI runs native key custody and legacy pinned transport with owned scratch', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-operations-qualification-key-custody.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf(`  ${path})`),
    end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.match(
    preflight,
    /pnpm exec tsc[^\n]+postgres-operations-qualification-key-custody\.test\.ts/u,
  );
  for (const name of [
    'qualification-key-provider',
    'http-qualification-key-provider',
    'qualification-key-custody-peer',
    'pinned-signing-transport',
    'http-notification-receipt-provider',
  ])
    assert.ok(preflight.includes(`src/domain/${name}.test.ts`));
  assert.ok(
    preflight.indexOf('export OPENPC_TEST_TMP_ROOT=') <
      preflight.indexOf('pnpm --dir services/identity-service exec vitest'),
  );
});

test('ordinary identity CI checks closed async scheduling and its payload owner before native admission', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-notification-async-custody.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf(`  ${path})`),
    end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.ok(preflight.includes('tests/integration/identity/notification-async-worker-cases.ts'));
  for (const name of [
    'async-worker-policy',
    'async-worker-guards',
    'async-worker',
    'delivery-start-preparation-guards',
    'delivery-cancellation-state',
  ])
    assert.ok(preflight.includes(`src/notifications/${name}.test.ts`));
});

test('ordinary identity CI checks native deployment inputs before PostgreSQL and pins owned clients', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const path = 'tests/integration/identity/postgres-operations-qualification-deployment.test.ts';
  assert.ok(runner.slice(0, runner.indexOf('if [ "$#"')).includes(path));
  const begin = runner.indexOf(`  ${path})`),
    end = runner.indexOf('    ;;', begin);
  assert.ok(begin > 0 && end > begin && end < runner.indexOf('docker run -d'));
  const preflight = runner.slice(begin, end);
  assert.ok(preflight.includes('--profile database --external-memory-gib 1.5 --reuse -- true'));
  assert.match(
    preflight,
    /pnpm exec tsc[^\n]+postgres-operations-qualification-deployment\.test\.ts/u,
  );
  for (const name of [
    'installation-process-observation.test.mjs',
    'qualification-deployment-observation.test.mjs',
    'qualification-deployment-peer.test.ts',
  ])
    assert.ok(preflight.includes(name));
  assert.ok(preflight.includes('openpc_image_tag identity-service'));
  assert.ok(preflight.includes('export OPENPC_QUALIFICATION_DEPLOYMENT_IMAGE_ID'));
  const root = JSON.parse(await readFile('package.json', 'utf8'));
  for (const path of [
    'scripts/operations/installation-qualification-inputs.test.mjs',
    'scripts/operations/installation-qualification-runtime.test.mjs',
    'tests/integration/runtime-fixtures/qualification-observer-packaged.test.mjs',
  ])
    assert.ok(root.scripts['test:unit'].includes(path));
  const identity = JSON.parse(await readFile('services/identity-service/package.json', 'utf8'));
  assert.match(
    identity.scripts['build:qualification-observer'],
    /run-project\.sh -- pnpm exec esbuild/u,
  );
});

test('ordinary Identity CI selects setup candidate runtime-role proof without an unrelated native wallet build', async () => {
  const runner = await readFile('tests/integration/identity/run-participant-readback.sh', 'utf8');
  const file = 'tests/integration/identity/postgres-setup-workbench.test.ts';
  assert.ok(runner.slice(runner.indexOf('test_files=('), runner.indexOf('\n)')).includes(file));
  assert.ok(
    !runner
      .slice(
        runner.indexOf('for test_file in'),
        runner.indexOf('done', runner.indexOf('for test_file in')),
      )
      .includes(file),
  );
  assert.match(
    runner,
    /vitest run --config tests\/integration\/identity\/vitest.config.ts "\$\{test_files\[@\]\}"/u,
  );
});
