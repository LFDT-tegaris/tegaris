import { readFileSync, realpathSync, statSync } from 'node:fs';
import { open, readFile } from 'node:fs/promises';
import { isAbsolute, relative, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { lookup } from 'node:dns/promises';

const execFileAsync = promisify(execFile);

// Installation selection is deliberately separate from historical feature
// configuration. Callers must save the resolved value with each new run.
const keys = [
  'codeRoot',
  'dataRoot',
  'runRoot',
  'project',
  'network',
  'composeFiles',
  'applicationOrigin',
];
function directory(value, name) {
  if (typeof value !== 'string' || !isAbsolute(value) || resolve(value) !== value)
    throw Error(`Invalid ${name}`);
  if (realpathSync(value) !== value || !statSync(value).isDirectory())
    throw Error(`${name} must be a canonical directory`);
  return value;
}
function inside(parent, child) {
  const path = relative(parent, child);
  return path === '' || (!path.startsWith('..') && !isAbsolute(path));
}
export function resolveInstallation(input, { forbiddenDataRoot } = {}) {
  if (
    !input ||
    typeof input !== 'object' ||
    Array.isArray(input) ||
    Object.keys(input).sort().join(',') !== [...keys].sort().join(',')
  )
    throw Error('Invalid installation profile');
  const codeRoot = directory(input.codeRoot, 'codeRoot');
  const dataRoot = directory(input.dataRoot, 'dataRoot');
  const runRoot = directory(input.runRoot, 'runRoot');
  if (/[,\r\n]/.test(dataRoot)) throw Error('Invalid installation mount path');
  if (forbiddenDataRoot) {
    const forbidden = directory(forbiddenDataRoot, 'forbiddenDataRoot');
    if (inside(forbidden, dataRoot) || inside(dataRoot, forbidden))
      throw Error('Installation data overlaps protected data');
  }
  if (
    !/^[a-z0-9][a-z0-9_-]*$/.test(input.project) ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(input.network)
  )
    throw Error('Invalid project or network');
  const origin = new URL(input.applicationOrigin);
  if (
    !['http:', 'https:'].includes(origin.protocol) ||
    origin.origin !== input.applicationOrigin ||
    origin.username ||
    origin.password
  )
    throw Error('Invalid application origin');
  if (!Array.isArray(input.composeFiles) || !input.composeFiles.length)
    throw Error('Compose files are required');
  const composeFiles = input.composeFiles.map((file) => {
    if (
      typeof file !== 'string' ||
      !isAbsolute(file) ||
      resolve(file) !== file ||
      realpathSync(file) !== file ||
      !statSync(file).isFile()
    )
      throw Error('Invalid Compose file');
    return Object.freeze({
      path: file,
      sha256: createHash('sha256').update(readFileSync(file)).digest('hex'),
    });
  });
  return Object.freeze({
    codeRoot,
    dataRoot,
    runRoot,
    project: input.project,
    network: input.network,
    composeFiles: Object.freeze(composeFiles),
    applicationOrigin: origin.origin,
  });
}
export function installationDigest(context) {
  return createHash('sha256').update(JSON.stringify(context)).digest('hex');
}

function snapshotPath(context, runDirectory) {
  const run = directory(runDirectory, 'runDirectory');
  if (!inside(context.runRoot, run) || run === context.runRoot)
    throw Error('Run is outside the selected run root');
  return `${run}/installation-profile.private.json`;
}

// Exclusive creation prevents a resumed run from replacing its original target.
export async function retainInstallation(context, runDirectory) {
  const path = snapshotPath(context, runDirectory);
  const bytes = `${JSON.stringify(context)}\n`;
  let file;
  try {
    file = await open(path, 'wx', 0o600);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    if (realpathSync(path) !== path) throw Error('Retained profile must not be a symlink');
    if ((await readFile(path, 'utf8')) !== bytes)
      throw Error('Retained installation profile differs');
    return installationDigest(context);
  }
  try {
    await file.writeFile(bytes);
    await file.sync();
  } finally {
    await file.close();
  }
  const parent = await open(runDirectory, 'r');
  try {
    await parent.sync();
  } finally {
    await parent.close();
  }
  return installationDigest(context);
}

export function verifyRetainedInstallationSync(context, runDirectory, expectedDigest) {
  if (!/^[a-f0-9]{64}$/.test(expectedDigest) || installationDigest(context) !== expectedDigest)
    throw Error('Installation profile digest differs');
  const path = snapshotPath(context, runDirectory);
  if (realpathSync(path) !== path) throw Error('Retained profile must not be a symlink');
  const bytes = readFileSync(path, 'utf8');
  if (bytes !== `${JSON.stringify(context)}\n`)
    throw Error('Retained installation profile differs');
  for (const file of context.composeFiles) {
    if (
      realpathSync(file.path) !== file.path ||
      createHash('sha256').update(readFileSync(file.path)).digest('hex') !== file.sha256
    )
      throw Error('Retained Compose configuration changed');
  }
}

export async function verifyRetainedInstallation(context, runDirectory, expectedDigest) {
  verifyRetainedInstallationSync(context, runDirectory, expectedDigest);
}

// Inspect results are supplied by the caller; this function does not run Docker
// or change the installation. Image identities and bind mounts must come from
// the already selected, pinned Compose configuration.
export function verifyInstallationContainers(context, containers, expected) {
  if (!Array.isArray(containers) || !expected || typeof expected !== 'object')
    throw Error('Invalid installation inspection');
  const services = new Map();
  for (const container of containers) {
    const labels = container.Config?.Labels ?? {};
    const service = labels['com.docker.compose.service'];
    if (
      labels['com.docker.compose.project'] !== context.project ||
      !service ||
      services.has(service)
    )
      throw Error('Unexpected or ambiguous Compose container');
    const pin = expected[service];
    if (!pin || !/^sha256:[a-f0-9]{64}$/.test(pin.imageId) || container.Image !== pin.imageId)
      throw Error(`Image pin differs for ${service}`);
    if (
      !container.State?.Running ||
      (container.State.Health && container.State.Health.Status !== 'healthy')
    )
      throw Error(`Service unavailable: ${service}`);
    if (!container.NetworkSettings?.Networks?.[context.network])
      throw Error(`Network differs for ${service}`);
    const binds = (container.Mounts ?? []).filter((mount) => mount.Type === 'bind');
    if (
      (container.Mounts ?? []).some(
        (mount) => mount.Type !== 'bind' && mount.Type !== 'tmpfs' && mount.RW,
      )
    )
      throw Error(`Unverified writable volume for ${service}`);
    for (const mount of binds) {
      if (mount.RW && !inside(context.dataRoot, mount.Source))
        throw Error(`Writable mount outside installation: ${service}`);
    }
    const actual = binds.map((mount) => [mount.Source, mount.Destination, !mount.RW]);
    const wanted = pin.binds;
    if (
      !Array.isArray(wanted) ||
      JSON.stringify(actual.sort()) !== JSON.stringify([...wanted].sort())
    )
      throw Error(`Bind mounts differ for ${service}`);
    services.set(service, true);
  }
  if (Object.keys(expected).some((service) => !services.has(service)))
    throw Error('Required Compose service is missing');
}

/** Read-only verification against the frozen Compose files and running Docker. */
export async function inspectInstallation(
  context,
  requiredServices,
  savedPins,
  { additionalOrigins = [], protectedRuntime } = {},
) {
  const validService = (service) => /^[a-z0-9][a-z0-9_-]*$/.test(service);
  if (
    !Array.isArray(requiredServices) ||
    !requiredServices.length ||
    new Set(requiredServices).size !== requiredServices.length ||
    requiredServices.some((service) => !validService(service))
  )
    throw Error('A unique required-service list is required');
  for (const file of context.composeFiles) {
    if (
      realpathSync(file.path) !== file.path ||
      createHash('sha256').update(readFileSync(file.path)).digest('hex') !== file.sha256
    )
      throw Error('Frozen Compose configuration changed');
  }
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      ([key]) => !/^(OPENPC_|CONTROL_|PARTICIPANT_|IDENTITY_|POLICY_|COMPOSE_)/u.test(key),
    ),
  );
  const docker = async (args) =>
    (
      await execFileAsync('docker', args, {
        cwd: context.codeRoot,
        env,
        timeout: 30000,
        maxBuffer: 8 * 1024 * 1024,
      })
    ).stdout;
  const args = [
    'compose',
    '--project-directory',
    context.codeRoot,
    '--project-name',
    context.project,
    ...context.composeFiles.flatMap(({ path }) => ['-f', path]),
  ];
  const definition = JSON.parse(await docker([...args, 'config', '--format', 'json']));
  if (
    definition.name !== context.project ||
    !Object.values(definition.networks ?? {}).some((network) => network.name === context.network)
  )
    throw Error('Compose project or network differs');
  const ids = (
    await docker(['ps', '-q', '--filter', `label=com.docker.compose.project=${context.project}`])
  )
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (!ids.length) throw Error('No running selected containers');
  const all = JSON.parse(await docker(['inspect', ...ids]));
  const networks = JSON.parse(await docker(['network', 'inspect', context.network]));
  if (networks.length !== 1) throw Error('Selected network is ambiguous');
  const selectedIds = new Set(all.map((container) => container.Id));
  if (Object.keys(networks[0].Containers ?? {}).some((id) => !selectedIds.has(id)))
    throw Error('Selected network contains containers outside the installation');
  const unavailableServices = (protectedRuntime?.services ?? []).filter((service) => {
    if (!validService(service)) throw Error('Invalid protected runtime service');
    const running = all.filter(
      (container) => container.Config?.Labels?.['com.docker.compose.service'] === service,
    );
    if (running.length > 1) throw Error(`Protected runtime service is ambiguous: ${service}`);
    const state = running[0]?.State;
    return !state?.Running || (state.Health && state.Health.Status !== 'healthy');
  });
  const required = new Set(requiredServices);
  const services = new Set([
    ...required,
    ...(protectedRuntime?.services ?? []).filter(
      (service) => !unavailableServices.includes(service),
    ),
  ]);
  const chosen = all.filter((container) =>
    services.has(container.Config?.Labels?.['com.docker.compose.service']),
  );
  const expected = {};
  const images = new Map();
  for (const service of services) {
    const spec = definition.services?.[service];
    if (!spec?.image) throw Error(`Missing configured image for ${service}`);
    if (!images.has(spec.image))
      images.set(
        spec.image,
        (await docker(['image', 'inspect', '--format', '{{.Id}}', spec.image])).trim(),
      );
    const imageId = images.get(spec.image);
    if (savedPins && required.has(service) && savedPins[service] !== imageId)
      throw Error(`Saved image pin differs for ${service}`);
    expected[service] = {
      imageId,
      binds: (spec.volumes ?? [])
        .filter((mount) => mount.type === 'bind')
        .map((mount) => [mount.source, mount.target, !!mount.read_only]),
    };
    const matches = chosen.filter(
      (container) => container.Config?.Labels?.['com.docker.compose.service'] === service,
    );
    if (matches.length !== 1) throw Error(`Service is missing or ambiguous: ${service}`);
    const environment = Object.fromEntries(
      matches[0].Config.Env.map((entry) => {
        const index = entry.indexOf('=');
        return [entry.slice(0, index), entry.slice(index + 1)];
      }),
    );
    if (
      Object.entries(spec.environment ?? {}).some(([key, value]) =>
        value === null ? Object.hasOwn(environment, key) : environment[key] !== value,
      )
    )
      throw Error(`Loaded configuration differs for ${service}`);
  }
  verifyInstallationContainers(context, chosen, expected);
  if (savedPins && Object.keys(savedPins).length !== requiredServices.length)
    throw Error('Saved image pin set differs');
  const origins = new Set([context.applicationOrigin, ...additionalOrigins]);
  if (protectedRuntime && !unavailableServices.length) origins.add(protectedRuntime.origin);
  for (const value of origins) {
    const origin = new URL(value);
    if (
      !['http:', 'https:'].includes(origin.protocol) ||
      origin.origin !== value ||
      origin.username ||
      origin.password ||
      !(
        ['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname) ||
        /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.localhost$/.test(origin.hostname)
      )
    )
      throw Error('Application origin must be a local bound endpoint');
    const addresses = await lookup(origin.hostname.replace(/^\[|\]$/g, ''), { all: true });
    if (
      !addresses.length ||
      addresses.some(({ address }) => address !== '::1' && !/^127\./.test(address))
    )
      throw Error('Application origin resolves outside loopback');
    const port = origin.port || (origin.protocol === 'https:' ? '443' : '80');
    const gateways = chosen.filter((container) =>
      Object.values(container.NetworkSettings?.Ports ?? {}).some((bindings) =>
        (bindings ?? []).some(
          (binding) => binding.HostPort === port && ['127.0.0.1', '::1'].includes(binding.HostIp),
        ),
      ),
    );
    if (gateways.length !== 1)
      throw Error('Application endpoint is not uniquely bound to this installation');
  }
  return {
    project: context.project,
    network: context.network,
    services: Object.fromEntries(
      requiredServices.map((service) => [service, expected[service].imageId]),
    ),
    ...(protectedRuntime ? { unavailableServices } : {}),
  };
}
