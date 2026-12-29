import { constants, accessSync, mkdirSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const action = process.argv[2];
const command = process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm';

function requiredDirectory(variableName) {
  const value = process.env[variableName];
  if (!value) {
    throw new Error(`${variableName} is required.`);
  }

  const directory = resolve(value);
  try {
    if (!statSync(directory).isDirectory()) {
      throw new Error('not a directory');
    }
  } catch {
    throw new Error(`${variableName} must name an existing directory: ${directory}`);
  }
  return directory;
}

function requiredExecutable(directory, executable) {
  const path = resolve(directory, executable);
  try {
    accessSync(path, constants.X_OK);
  } catch {
    throw new Error(`Required executable is unavailable: ${path}`);
  }
  return path;
}

function requiredTemporaryDirectory() {
  const value = process.env.OPENPC_PNC_TMP_ROOT;
  if (!value) {
    throw new Error('OPENPC_PNC_TMP_ROOT is required.');
  }

  const directory = resolve(value);
  if (directory === '/tmp' || directory.startsWith('/tmp/')) {
    throw new Error('OPENPC_PNC_TMP_ROOT must not use /tmp.');
  }
  mkdirSync(directory, { recursive: true });
  if (!statSync(directory).isDirectory()) {
    throw new Error(`OPENPC_PNC_TMP_ROOT must name a directory: ${directory}`);
  }
  return directory;
}

function run(program, args, environment) {
  const result = spawnSync(program, args, {
    cwd: process.cwd(),
    env: environment,
    stdio: 'inherit',
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

const temporaryRoot = requiredTemporaryDirectory();
const temporaryEnvironment = {
  ...process.env,
  ASYNCAPI_METRICS_CONFIG_PATH: resolve(temporaryRoot, 'asyncapi-analytics.json'),
  CI: 'true',
  TMPDIR: temporaryRoot,
  TMP: temporaryRoot,
  TEMP: temporaryRoot,
};

if (action === 'run-pnpm') {
  run(command, process.argv.slice(3), temporaryEnvironment);
} else if (action === 'run-node') {
  run(process.execPath, process.argv.slice(3), temporaryEnvironment);
} else if (action === 'run-tsx') {
  run(process.execPath, ['--import', 'tsx', ...process.argv.slice(3)], temporaryEnvironment);
} else {
  const toolchainBin = requiredDirectory('OPENPC_C17_TOOLCHAIN_BIN');
  const protoc = requiredExecutable(toolchainBin, 'protoc');
  const environment = {
    ...temporaryEnvironment,
    PATH: `${toolchainBin}:${process.env.PATH ?? ''}`,
    PROTOC: protoc,
  };

  if (action === 'generate-rust') {
    run(
      'cargo',
      ['run', '--locked', '-p', 'pc-contracts', '--bin', 'generate-rust-contracts'],
      environment,
    );
  } else if (action === 'validate-proto') {
    requiredExecutable(toolchainBin, 'buf');
    run(
      process.execPath,
      ['--import', 'tsx', 'scripts/contracts/validate-proto.ts'],
      environment,
    );
  } else {
    throw new Error(
      'Expected a contract toolchain action: run-pnpm, run-node, run-tsx, generate-rust, or validate-proto.',
    );
  }
}
