import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { appendFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { config, projectRoot } from './config.mjs';
import { temporaryRoot } from './state.mjs';
import { defaultServiceConfiguration, serviceConfiguration } from '../service-configuration.mjs';
export function composeArgs(run, args) {
  if (run.installation) throw Error('Installation context does not belong to this event run');
  const pins = join(
    run.directory,
    run.state.newUiWorkbench ? 'compose.new-ui.pinned.private.json' : 'compose.pinned.private.json',
  );
  if (run.state.newUiWorkbench && !existsSync(pins))
    throw Error('New Workbench image pins are missing');
  return [
    'compose',
    '--project-name',
    defaultServiceConfiguration.original.project,
    '--env-file',
    join(run.directory, 'compose.env'),
    '-f',
    join(projectRoot, 'compose.yaml'),
    ...(existsSync(pins) ? ['-f', pins] : []),
    ...args,
  ];
}
export async function capture(
  command,
  args,
  { input, timeoutMs = config.limits.requestMs, ...options } = {},
) {
  const environment =
    command === 'docker' && args[0] === 'compose'
      ? Object.fromEntries(
          Object.entries(process.env).filter(
            ([key]) => !/^(OPENPC_|CONTROL_|PARTICIPANT_|IDENTITY_|POLICY_|COMPOSE_)/u.test(key),
          ),
        )
      : process.env;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: projectRoot,
      env: { ...environment, TMPDIR: temporaryRoot },
      timeout: timeoutMs,
      ...options,
      stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    });
    let size = 0,
      errorSize = 0;
    const chunks = [],
      errors = [];
    child.stdout.on('data', (part) => {
      size += part.length;
      if (size > 8 * 1024 * 1024) child.kill();
      else chunks.push(part);
    });
    child.stderr.on('data', (part) => {
      errorSize += part.length;
      if (errorSize <= 65536) errors.push(part);
    });
    if (input !== undefined) {
      child.stdin.on('error', () => {});
      child.stdin.end(input);
    }
    child.on('error', () => reject(Error('Helper process could not start')));
    child.on('close', async (code) => {
      if (code === 0 && size <= 8 * 1024 * 1024) return resolve(Buffer.concat(chunks).toString());
      await mkdir(join(temporaryRoot, 'logs'), { recursive: true, mode: 0o700 });
      await appendFile(
        join(temporaryRoot, 'logs/subprocess-errors.private.log'),
        JSON.stringify({
          at: new Date().toISOString(),
          command,
          code,
          stderr: Buffer.concat(errors).toString(),
        }) + '\n',
        { mode: 0o600 },
      );
      const failure = Error('Helper process failed; inspect feature private subprocess log');
      // Private structured cause permits narrow transient-read handling. Never
      // expose raw stderr through the CLI or treat an uncertain write as retryable.
      failure.processFailure = { code, stderr: Buffer.concat(errors).toString() };
      reject(failure);
    });
  });
}
export async function databaseRead(run, database, sql) {
  const databases = serviceConfiguration(run).databases;
  if (!Object.hasOwn(databases, database)) throw Error('Unknown read-only database');
  const { service, name, user } = databases[database];
  const result = await capture(
    'docker',
    composeArgs(run, [
      'exec',
      '-T',
      service,
      'psql',
      '-X',
      '-qAt',
      '-v',
      'ON_ERROR_STOP=1',
      '-U',
      user,
      '-d',
      name,
      '-c',
      `BEGIN READ ONLY; ${sql}; COMMIT;`,
    ]),
  );
  return result
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}
