import {
  authenticatePublicOperationsSources,
  operationsSourceProfiles,
} from './installation-source-authentication.mjs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import manifest from '../../package.json' with { type: 'json' };
import {
  InstallationConfigError,
  invalid,
  readConfigurationBytes,
  loadInstallationSources,
} from './installation-config-inputs.mjs';
import { prepareInstallationCandidate } from './installation-config-validation.mjs';

export {
  materializeInstallationCandidate,
  renderInstallationCandidate,
} from './installation-config-materialize.mjs';
export { prepareInstallationCandidate } from './installation-config-validation.mjs';

export function parseInstallationArguments(args) {
  const options = {};
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (
      !['--config', '--profile', '--check-config', '--print-effective-digest'].includes(argument) ||
      Object.hasOwn(options, argument)
    )
      invalid('INSTALLER_ARGUMENT');
    if (argument === '--config' || argument === '--profile') {
      const value = args[++index];
      if (!value || value.startsWith('--')) invalid('INSTALLER_ARGUMENT');
      options[argument] = value;
    } else options[argument] = true;
  }
  if (
    !options['--config'] ||
    !options['--profile'] ||
    (!options['--check-config'] && !options['--print-effective-digest'])
  )
    invalid('INSTALLER_ARGUMENT');
  return options;
}

/**
 * Uses shipped C17 schema/profile inputs; the qualification owner may supply the
 * external archive location through code. Neither input grants trust or accepts trust booleans.
 * Only the standalone source check can succeed before generation admission.
 */
export async function checkInstallationConfig(args, { c17Root, environment = process.env } = {}) {
  if (process.versions.node !== manifest.engines.node) invalid('TOOLCHAIN_MISMATCH');
  if (args.length === 1 && args[0] === '--verify-public-sources' && c17Root === undefined) {
    const read = (path) =>
      readConfigurationBytes(fileURLToPath(new URL('../../config/' + path, import.meta.url)));
    const schemaBytes = await read('schema/effective-configuration.schema.json');
    const profiles = await Promise.all(
      Object.keys(operationsSourceProfiles).map(
        async (profile) =>
          authenticatePublicOperationsSources({
            profile,
            schemaBytes,
            profileBytes: await read('profiles/' + profile + '.yaml'),
          }).identity,
      ),
    );
    return {
      exitCode: 0,
      result: { state: 'SOURCE_AUTHENTICATED', startupAllowed: false, profiles },
    };
  }
  const options = parseInstallationArguments(args);
  const sources = await loadInstallationSources({
    c17Root,
    environment,
    profile: options['--profile'],
    sitePath: options['--config'],
  });
  if (c17Root === undefined)
    authenticatePublicOperationsSources({
      profile: sources.profile,
      schemaBytes: sources.schemaBytes,
      profileBytes: sources.profileBytes,
    });
  const candidate = prepareInstallationCandidate(sources);
  return {
    exitCode: 2,
    result: {
      state: 'BLOCKED',
      startupAllowed: false,
      blockers:
        c17Root === undefined
          ? candidate.blockers.filter((reason) => reason !== 'C17_INPUT_AUTHENTICATION_UNBOUND')
          : candidate.blockers,
      // No effective digest exists before signed generation admission and owner effectiveness.
      ...(options['--print-effective-digest'] ? { effectiveDigest: null } : {}),
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { exitCode, result } = await checkInstallationConfig(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result)}\n`);
    process.exitCode = exitCode;
  } catch (error) {
    const safe =
      error instanceof InstallationConfigError
        ? error
        : new InstallationConfigError('INPUT_UNAVAILABLE');
    process.stderr.write(`${JSON.stringify({ code: safe.code, reason: safe.reason })}\n`);
    process.exitCode = 2;
  }
}
