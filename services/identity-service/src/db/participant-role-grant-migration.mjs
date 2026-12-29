import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import {
  participantRoleGrantGuardsSql,
  participantRoleGrantResourceSql,
} from './participant-role-grant-guards.mjs';

export async function projectParticipantRoleGrant(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  if (
    (schema.match(/CREATE TABLE /gu) ?? []).length !== 1 ||
    !schema.includes('CREATE TABLE "control"."participant_role_grant"')
  )
    throw new Error('Unexpected Participant role grant migration');
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  const migrationContext = `SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);`;
  await writeFile(
    path,
    `-- Generated from the Participant role-grant schema and security owner.\nSET ROLE openpc_control_owner;\n${migrationContext}\n${schema}\n${participantRoleGrantGuardsSql}\n${participantRoleGrantResourceSql}\n`,
  );
}
