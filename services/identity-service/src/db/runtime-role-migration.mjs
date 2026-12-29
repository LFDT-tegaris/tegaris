import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { runtimeRoleGuardsSql } from './runtime-role-guards.mjs';

export async function projectRuntimeRoles(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_roles\.sql$/u.test(name))
    throw new Error('Unexpected runtime role migration');
  const path = new URL(name, directory),
    schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const statements = schema
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.length !== 3 ||
    statements.some((value) => !value.startsWith('ALTER TABLE "control"."authority_role" ')) ||
    statements.filter((value) => value.includes('ADD COLUMN')).length !== 2 ||
    !schema.includes('"role_class"') ||
    !schema.includes('"runtime_capability_ids"') ||
    !schema.includes('"authority_role_class_scope_ck"')
  )
    throw new Error('Runtime role migration contains unrelated schema changes');
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Runtime role scaffold changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Runtime limiting templates and exact governed direct-assignment provenance.
SET ROLE openpc_control_owner;
SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);
${schema}
${runtimeRoleGuardsSql}
`,
  );
}
