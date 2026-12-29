import { readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

const defaults = JSON.parse(readFileSync(new URL('./config.services.json', import.meta.url)));
const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/u;

function validate(value, shape, field) {
  if (typeof shape === 'string') {
    if (typeof value !== 'string' || !namePattern.test(value))
      throw Error(`Invalid verification service configuration: ${field}`);
    return value;
  }
  const keys = Object.keys(shape);
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(value, key))
  )
    throw Error(`Invalid verification service configuration: ${field}`);
  return Object.freeze(
    Object.fromEntries(
      keys.map((key) => [key, validate(value[key], shape[key], `${field}.${key}`)]),
    ),
  );
}

export const defaultServiceConfiguration = validate(defaults, defaults, 'services');

let reviewConfiguration;
export function serviceConfiguration(run) {
  const path = run?.installation && process.env.OPENPC_VERIFICATION_SERVICES_CONFIG;
  if (!path) return defaultServiceConfiguration;
  if (!reviewConfiguration) {
    if (!isAbsolute(path) || resolve(path) !== path || realpathSync(path) !== path)
      throw Error('Verification service configuration must be a canonical absolute file');
    reviewConfiguration = {
      path,
      settings: validate(JSON.parse(readFileSync(path)), defaults, 'services'),
    };
  }
  if (reviewConfiguration.path !== path)
    throw Error('Verification service configuration changed during the invocation');
  return reviewConfiguration.settings;
}
