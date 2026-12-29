import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  selectNewControlMigration,
  assertUnprojectedControlMigration,
} from './control-migration-generation.mjs';
import { walletRpcGuardsSql } from './wallet-rpc-guards.mjs';
import { walletRpcProtocol } from '../../../../packages/security-kernel/src/wallet-rpc.js';

/** Bounded additive credential custody. Never rewrite old migrations or source
 * records to fit a new test lifetime or authentication mechanism. */
export async function projectWalletRpc(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_wallet_rpc\.sql$/u.test(name)) throw new Error('Unexpected wallet RPC migration');
  const path = new URL(name, directory),
    schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const statements = schema
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.filter((value) => value.startsWith('CREATE TABLE ')).length !== 2 ||
    statements.some(
      (value) => !value.includes('"wallet_rpc_challenge"') && !value.includes('"wallet_rpc_lease"'),
    )
  )
    throw new Error('Wallet RPC migration includes unrelated schema changes');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Dedicated wallet authentication challenges and leases; no browser session grant.
SET ROLE openpc_control_owner;
SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'${walletRpcProtocol.authenticationAction}',true);
${schema}
${walletRpcGuardsSql}
`,
  );
}

export async function projectWalletRecoveryWitness(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_wallet_recovery_witness\.sql$/u.test(name)) throw Error('Unexpected migration');
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  const start = walletRpcGuardsSql.indexOf('CREATE OR REPLACE FUNCTION openpc.guard_wallet_rpc_challenge()');
  const end = walletRpcGuardsSql.indexOf('\nEND $$;', start);
  if (start < 0 || end < start || scaffold.replace(/--[^\n]*/gu, '').trim())
    throw Error('Expected the wallet challenge guard and empty custom migration');
  await writeFile(
    path,
    '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\nSET ROLE openpc_control_owner;\n' +
      walletRpcGuardsSql.slice(start, end + '\nEND $$;'.length) + '\n',
  );
}
