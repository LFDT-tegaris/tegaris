import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import {
  platformInitialConfirmationGrantsSql,
  platformInitialConfirmationGuardsSql,
  platformInitialContextReadGrantsSql,
  platformInitialGrantsSql,
  platformInitialGuardsSql,
} from './platform-initial-guards.mjs';
import { platformEnvelopeScopeGuardsSql } from './platform-envelope-scope-guards.mjs';
import { platformRecoveryResourceSql } from './platform-recovery-lease-guards.mjs';

/** Project only the security owners required by this newly generated schema. */
export async function projectPlatformInitialMigration(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const role = 'CREATE ROLE "openpc_platform_initial_runtime" WITH NOINHERIT;';
  if (
    !schema.startsWith(role) ||
    (schema.match(/CREATE TABLE /gu) ?? []).length !== 2 ||
    !schema.includes('CREATE TABLE "control"."platform_initial_installation"') ||
    !schema.includes('CREATE TABLE "control"."platform_initial_operator"')
  ) {
    throw new Error('Unexpected initial Platform Drizzle schema');
  }
  // Existing FORCE RLS tables are consulted while PostgreSQL validates foreign keys,
  // even though these two new tables are empty. Supply the installation scope.
  const context = `SELECT openpc.set_request_context('PARTICIPANT',
    '018f0000-0000-7000-8000-000000000101'::uuid,
    '018f0000-0000-7000-8000-000000000201'::uuid,
    '018f0000-0000-7000-8000-000000000301'::uuid,
    'ACT-IDENTITY_CREATE_SESSION-V1',true);`;
  const generated = `-- Generated from the initial Platform schema and its security owners.\nRESET ROLE;\n${role}\nSET ROLE openpc_control_owner;\n${context}\n${schema.slice(role.length)}\nALTER TABLE control.platform_initial_installation FORCE ROW LEVEL SECURITY;\nALTER TABLE control.platform_initial_operator FORCE ROW LEVEL SECURITY;\n${platformInitialGuardsSql}\n${platformInitialGrantsSql}\n`;
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  await writeFile(path, generated, 'utf8');
}

/** A new Drizzle scaffold updates only the initial installation's guards. */
export async function projectPlatformInitialReenrollment(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  if (!/^[0-9]{4}_platform_initial_reenrollment\.sql$/u.test(name))
    throw new Error('Unexpected initial Platform migration');
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Initial Platform update requires an empty Drizzle scaffold');
  if ((await readFile(path, 'utf8')) !== scaffold) throw new Error('Drizzle scaffold changed');
  await writeFile(
    path,
    `-- Generated from the initial Platform security owners.\n${platformInitialGuardsSql}\n${platformInitialGrantsSql}\n`,
    'utf8',
  );
}

/** Project the new confirmation table without rewriting prior migration history. */
export async function projectPlatformInitialConfirmation(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  if (
    (schema.match(/CREATE TABLE /gu) ?? []).length !== 1 ||
    !schema.includes('CREATE TABLE "control"."platform_initial_confirmation"')
  )
    throw new Error('Unexpected initial Platform confirmation schema');
  const context = `SELECT openpc.set_request_context('PARTICIPANT',
    '018f0000-0000-7000-8000-000000000101'::uuid,
    '018f0000-0000-7000-8000-000000000201'::uuid,
    '018f0000-0000-7000-8000-000000000301'::uuid,
    'ACT-IDENTITY_UPDATE_STEP_UP-V1',true);`;
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  await writeFile(
    path,
    `-- Generated from the initial Platform confirmation schema.\nSET ROLE openpc_control_owner;\n${context}\n${schema}\nALTER TABLE control.platform_initial_confirmation FORCE ROW LEVEL SECURITY;\n${platformInitialConfirmationGuardsSql}\n${platformInitialConfirmationGrantsSql}\n`,
    'utf8',
  );
}

/** Project only the context visibility and named initial provisioning scope. */
export async function projectPlatformInitialActivation(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  if (
    (schema.match(/CREATE POLICY /gu) ?? []).length !== 2 ||
    !schema.includes('platform_initial_installation_context_read') ||
    !schema.includes('platform_initial_operator_context_read') ||
    /CREATE TABLE|DROP TABLE|ALTER TABLE/iu.test(schema)
  )
    throw new Error('Unexpected initial Platform activation schema');
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  await writeFile(
    path,
    `-- Generated from initial Platform context and scope owners.\nSET ROLE openpc_control_owner;\n${schema}\n${platformInitialContextReadGrantsSql}\n${platformInitialGuardsSql}\n${platformEnvelopeScopeGuardsSql}\n${platformRecoveryResourceSql}\n`,
    'utf8',
  );
}
