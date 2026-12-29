import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import {
  participantRoleAssignmentGuardsSql,
  participantRoleAssignmentResourceSql,
} from './participant-role-assignment-guards.mjs';
import { directoryGroupContextGuardSql } from './directory-group-guards.mjs';

/** Project only the new sidecar; never rewrite applied migration history. */
export async function projectParticipantRoleAssignment(name) {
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
    !schema.includes('CREATE TABLE "control"."participant_role_assignment_authority"')
  )
    throw new Error('Unexpected Participant role-assignment migration');
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  const context = `SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);`;
  await writeFile(
    path,
    `-- Generated from the Participant role-assignment schema and security owner.\nSET ROLE openpc_control_owner;\n${context}\n${schema}\n${participantRoleAssignmentGuardsSql}\n${participantRoleAssignmentResourceSql}\n${directoryGroupContextGuardSql}\n`,
  );
}
