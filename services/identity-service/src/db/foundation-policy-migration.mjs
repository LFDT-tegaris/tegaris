import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import {
  foundationPolicyGrantsSql,
  foundationPolicyGuardsSql,
} from './foundation-policy-guards.mjs';

/** Project only the new foundation schema and its ownership guards. */
export async function projectFoundationPolicy(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  if (
    (schema.match(/CREATE TABLE /gu) ?? []).length !== 2 ||
    !schema.includes('CREATE TABLE "control"."foundation_policy"') ||
    !schema.includes('CREATE TABLE "control"."foundation_policy_confirmation"')
  )
    throw new Error('Unexpected foundation policy migration');
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  // Foreign-key validation needs an RLS context even though the new tables are empty.
  const migrationContext = `SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),
    uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);`;
  await writeFile(
    path,
    `-- Generated from the foundation policy schema and security owners.\nSET ROLE openpc_control_owner;\n${migrationContext}\n${schema}\n${foundationPolicyGrantsSql}\n${foundationPolicyGuardsSql}\n`,
    'utf8',
  );
}
