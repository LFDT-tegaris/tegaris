// Small external client for the manual guide. It never configures policies,
// renews services, activates targets or sends blockchain transactions.
import { readFile, copyFile, mkdir } from 'node:fs/promises';
import { openSync, writeSync, fsyncSync, closeSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { config, readerRoot } from './lib/config.mjs';
import { issueLease, leasePath } from './lib/wallet.mjs';
import { connectEvents, protectedHttp } from './lib/rpc.mjs';
import { privateJson, readJson, temporaryRoot } from './lib/state.mjs';

const [option, settingsFile, command, block] = process.argv.slice(2);
if (option !== '--config' || !settingsFile || !['lease', 'subscribe', 'logs'].includes(command))
  throw Error('Usage: manual-reader.mjs --config SETTINGS.json lease|subscribe|logs [0xBLOCK]');
if (command === 'logs' && !/^0x(?:0|[1-9a-f][0-9a-f]*)$/iu.test(block ?? ''))
  throw Error('logs requires one canonical hexadecimal block number');
if (command !== 'logs' && block !== undefined) throw Error('Unexpected command argument');

const settings = z
  .strictObject({
    privateDirectory: z.string().min(1),
    composeEnvFile: z.string().min(1),
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    runtimeTargetId: z.uuidv7(),
    reader: z.enum(['A', 'B', 'C']),
    walletBindingId: z.uuidv7(),
    contractAddress: z.string().regex(/^0x[0-9a-f]{40}$/iu),
    // Client patience only; use the actual qualified HTTP profile's budget.
    httpReadBudgetMs: z.number().int().min(1001).max(60000),
  })
  .parse(JSON.parse(await readFile(resolve(settingsFile), 'utf8')));
const directory = resolve(readerRoot, settings.privateDirectory);
if (!directory.startsWith(resolve(temporaryRoot) + '/'))
  throw Error('Private output must be inside the configured reader state directory');
await mkdir(directory, { recursive: true, mode: 0o700 });
const frozen = join(directory, 'reader-settings.private.json');
const previous = await readJson(frozen).catch((error) => {
  if (error.code !== 'ENOENT') throw error;
});
if (previous && !isDeepStrictEqual(previous, settings))
  throw Error('Reader scope changed; preserve the original directory and use a new one');
if (!previous) await privateJson(frozen, settings);
// Used only by existing diagnostics/reconciliation; no database writes.
const composeFile = join(directory, 'compose.env');
const storedCompose = await readFile(composeFile).catch((error) => {
  if (error.code !== 'ENOENT') throw error;
});
if (!storedCompose) await copyFile(resolve(readerRoot, settings.composeEnvFile), composeFile);

const run = {
  directory,
  state: {
    resources: {
      participant: {
        participantId: settings.participantId,
        privacyDomainId: settings.privacyDomainId,
      },
      runtimeTargetId: settings.runtimeTargetId,
      actors: { [settings.reader]: { walletBindingId: settings.walletBindingId } },
      currentEventReadConfiguration: {
        httpProfile: { timeout_budget_millis: settings.httpReadBudgetMs },
      },
    },
  },
};
const name = settings.reader;
const save = async (kind, value) => {
  await privateJson(join(directory, `${kind}-${Date.now()}.private.json`), value);
  console.log(JSON.stringify(value, null, 2));
};
if (command === 'lease') {
  const existing = await readJson(leasePath(run, name)).catch((error) => {
    if (error.code !== 'ENOENT') throw error;
  });
  if (existing) {
    if (Date.parse(existing.expiresAt) <= Date.now())
      throw Error(
        'Recorded lease expired; preserve it and explicitly select a new private directory',
      );
    console.log(
      JSON.stringify({ leaseId: existing.leaseId, expiresAt: existing.expiresAt, reused: true }),
    );
  } else console.log(JSON.stringify(await issueLease(run, name)));
} else if (command === 'logs') {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'eth_getLogs',
    params: [
      {
        address: settings.contractAddress,
        fromBlock: block,
        toBlock: block,
      },
    ],
  });
  const response = await protectedHttp(run, name, body);
  await save('http', response);
  if (response.httpStatus < 200 || response.httpStatus >= 300 || response.body?.error)
    process.exitCode = 1;
} else {
  const client = await connectEvents(run, name);
  const notificationFile = join(
    directory,
    `notifications-${Date.now()}-${process.pid}.private.jsonl`,
  );
  const notificationFd = openSync(notificationFile, 'wx', 0o600);
  const stop = client.observeRecords((frame) => {
    writeSync(
      notificationFd,
      JSON.stringify({ observedAt: new Date().toISOString(), frame }) + '\n',
    );
    fsyncSync(notificationFd);
    console.log(JSON.stringify(frame));
  });
  try {
    const ack = await client.command('eth_subscribe', [
      'logs',
      { address: settings.contractAddress },
    ]);
    await save('subscription', ack);
    if (ack.error) process.exitCode = 1;
    else {
      if (typeof ack.result !== 'string') throw Error('Subscription acknowledgement missing');
      console.log(
        `Listening for ${config.limits.eventWaitMs / 1000}s; leave this terminal open before sending the event.`,
      );
      await new Promise((resolveWait) => setTimeout(resolveWait, config.limits.eventWaitMs));
      if (client.closed) throw Error(client.failure);
      await save('notifications', client.drainRecords(ack.result));
      const unsubscribed = await client.command('eth_unsubscribe', [ack.result]);
      if (unsubscribed.error) process.exitCode = 1;
    }
  } finally {
    stop();
    closeSync(notificationFd);
    await client.close();
  }
}
