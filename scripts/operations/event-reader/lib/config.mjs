import { readFileSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';

export const projectRoot = fileURLToPath(new URL('../../../../', import.meta.url));
if (
  process.env.OPENPC_VERIFICATION_INSTALLATION_PROFILE ||
  process.env.OPENPC_EVENT_VERIFICATION_CONFIG ||
  process.env.OPENPC_VERIFICATION_CONFIG ||
  process.env.OPENPC_V2_EVENT_ROOT
)
  throw Error('Use the manual reader configuration without a test installation override');

const origin = z.url().refine((value) => new URL(value).origin === value);
const positive = z.number().int().positive().safe();
const configSchema = z.strictObject({
  application: z.strictObject({ baseUrl: origin }),
  chain: z.strictObject({ chainId: z.string().regex(/^\d+$/u) }),
  wallets: z.strictObject({
    file: z.literal('Agents/envs/wallet.env'),
    aliases: z.strictObject({ A: z.string(), B: z.string(), C: z.string() }),
  }),
  runtime: z.strictObject({
    endpoint: z.url().refine((value) => {
      const u = new URL(value);
      return u.protocol === 'wss:' && !u.username && !u.password && !u.search && !u.hash;
    }),
    caFile: z.literal('volumes/local/runtime/tls/ads-ca.pem'),
  }),
  limits: z.strictObject({
    requestMs: positive.max(60000),
    eventWaitMs: positive.max(600000),
    maximumResponseBytes: positive.max(4194304),
    maximumQueuedRecords: positive.max(256),
  }),
  paths: z.strictObject({
    temporary: z.literal('Agents/tmp/normal-events'),
  }),
  tooling: z.strictObject({
    nativeCodec: z
      .string()
      .regex(/^Agents\/tmp\/normal-events\/[a-zA-Z0-9_./-]+$/u)
      .refine(
        (value) => !value.split('/').includes('..'),
        'Native tooling must remain inside normal-events temporary storage',
      ),
  }),
});

const defaults = configSchema.parse(
  JSON.parse(readFileSync(new URL('../config.json', import.meta.url), 'utf8')),
);
// A private client directory can supply connection details, never executable names.
const home = process.env.OPENPC_EVENT_READER_HOME;
function portableConfig(directory) {
  if (
    !isAbsolute(directory) ||
    realpathSync(directory) !== directory ||
    directory === resolve(projectRoot) ||
    directory.startsWith(projectRoot)
  )
    throw Error('Choose a canonical absolute reader home outside the checkout');
  const info = statSync(directory);
  if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o077) !== 0)
    throw Error('Reader home must be an owner-only directory');
  const connection = z
    .strictObject({
      baseUrl: origin.refine((value) => {
        const { protocol, hostname } = new URL(value);
        return (
          protocol === 'https:' ||
          (protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(hostname))
        );
      }, 'Use HTTPS or a loopback HTTP origin'),
      chainId: configSchema.shape.chain.shape.chainId,
      endpoint: configSchema.shape.runtime.shape.endpoint,
    })
    .parse(JSON.parse(readFileSync(join(directory, 'connection.json'), 'utf8')));
  return {
    ...defaults,
    application: { baseUrl: connection.baseUrl },
    chain: { chainId: connection.chainId },
    wallets: { ...defaults.wallets, file: join(directory, 'wallet.env') },
    runtime: { endpoint: connection.endpoint, caFile: join(directory, 'ads-ca.pem') },
    paths: { temporary: join(directory, 'runs') },
    tooling: { nativeCodec: join(directory, 'cargo/debug/openpc-policy-evaluator') },
  };
}
export const readerRoot = home ?? projectRoot;
export const config = home === undefined ? defaults : portableConfig(home);
export const toolingSettings = config.tooling;
