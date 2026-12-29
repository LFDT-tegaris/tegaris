import assert from 'node:assert/strict';
import { dirname, join, resolve } from 'node:path';
import { readFile, writeFile } from 'node:fs/promises';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';

export function rpcPayloadRetirementInputs(recordIds) {
  assert.ok(Array.isArray(recordIds) && recordIds.length > 0 && recordIds.length <= 16);
  for (const [index, value] of recordIds.entries()) {
    assert.match(value, /^rpc:[0-9a-f]{64}:[1-9][0-9]{0,19}$/u);
    assert.ok(BigInt(value.split(':')[2]) <= 18446744073709551615n);
    if (index) assert.ok(value > recordIds[index - 1]);
  }
  return [...recordIds];
}

export async function withRpcPayloadRetirementSigning(
  { secretRoot, dataRoot, compose, privacyDomainId, recordIds },
  run,
) {
  rpcPayloadRetirementInputs(recordIds);
  const exec = promisify(execFile);
  await exec('bash', [
    'scripts/maintenance/run-bounded.sh',
    '--profile',
    'runtime-target',
    '--reuse',
    '--',
    'true',
  ]);
  assert.deepEqual(compose.slice(0, 2), ['docker', 'compose']);
  assert.match(privacyDomainId, /^[0-9a-f-]{36}$/u);
  const root = resolve(dirname(secretRoot));
  assert.equal(resolve(dataRoot), join(root, 'data'));
  assert.equal(resolve(secretRoot), join(root, 'secrets'));
  const network = process.env;
  assert.equal(network.OPENPC_LOCAL_RUNTIME_NETWORK_ROOT, root);
  const project = compose[compose.indexOf('-p') + 1];
  assert.ok(compose.includes('-p'));
  assert.equal(
    (await readFile(join(root, '.openpc-local-runtime-owner'), 'utf8')).trim(),
    `openpc-local-runtime:${project}:${network.OPENPC_LOCAL_RUNTIME_NETWORK_OWNER}`,
  );
  const call = (command, args) => exec(command, args, { timeout: 90000, maxBuffer: 1048576 });
  const config = async (command) =>
    JSON.parse(
      (
        await call(command[0], [
          ...command.slice(1),
          '--profile',
          'astra05',
          'config',
          '--format',
          'json',
        ])
      ).stdout,
    );
  const guard = async (command) => {
    const rendered = await config(command);
    try {
      execFileSync(
        process.execPath,
        [
          'scripts/maintenance/local-runtime-network.mjs',
          'before',
          root,
          project,
          network.OPENPC_LOCAL_RUNTIME_NETWORK_OWNER,
          network.OPENPC_LOCAL_RUNTIME_NETWORK_SUBNET,
          network.OPENPC_LOCAL_RUNTIME_NETWORK_GATEWAY,
          'retained',
        ],
        { input: JSON.stringify(rendered), stdio: ['pipe', 'pipe', 'pipe'] },
      );
    } catch (error) {
      // The guard argv contains the root ownership token. Keep only its closed
      // diagnostic, never the subprocess command or environment in a failure.
      const diagnostic = String(error.stderr ?? '').match(/OPENPC_NETWORK\|BLOCKED\|[a-z-]+/u)?.[0];
      throw new Error(diagnostic ?? 'RPC retirement network admission failed');
    }
  };
  await guard(compose);
  const baseline = await config(compose);
  assert.equal(
    baseline.services['control-api'].environment.CONTROL_API_SIGNING_WORKLOAD_CREDENTIAL_ID,
    '018f0000-0000-7000-8000-000000000195',
  );
  await call(process.execPath, [
    '--import',
    'tsx',
    'tests/integration/runtime-fixtures/signing-provider-bootstrap.ts',
    secretRoot,
    join(dataRoot, 'signing-provider'),
    '--rpc-retirement',
    privacyDomainId,
  ]);
  const overlay = join(dataRoot, 'rpc-retirement-clean-signing.json');
  const value = JSON.stringify({
    services: {
      'control-api': {
        environment: {
          CONTROL_API_SIGNING_WORKLOAD_CREDENTIAL_ID: '018f0000-0000-7000-8000-000000091195',
          CONTROL_API_SIGNING_FINALIZER_ENABLED: '0',
        },
      },
      'signing-provider': { environment: { OPENPC_SIGNING_PROVIDER_RPC_RETIREMENT: '1' } },
    },
    secrets: Object.fromEntries(
      [
        'business_provider_ca',
        'business_provider_server_cert',
        'business_provider_server_key',
        'business_api_cert',
        'business_api_key',
      ].map((name) => [
        name,
        { file: join(secretRoot, 'rpc-retirement-transport', name + '.pem') },
      ]),
    ),
  });
  try {
    await writeFile(overlay, value, { mode: 0o600, flag: 'wx' });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    assert.equal(await readFile(overlay, 'utf8'), value);
  }
  const selected = [...compose, '-f', overlay];
  const start = async (command) => {
    await guard(command);
    for (const service of ['signing-provider', 'control-api'])
      await call(command[0], [
        ...command.slice(1),
        'up',
        '-d',
        '--wait',
        '--force-recreate',
        '--no-deps',
        '--no-build',
        '--pull',
        'never',
        service,
      ]);
  };
  await start(selected);
  let completed = false;
  try {
    const result = await run(selected);
    completed = true;
    return result;
  } finally {
    // On failure the owning runner retains the selected configuration and the
    // original effect for diagnosis; it must never blindly replay this phase.
    if (completed) await start(compose);
  }
}
