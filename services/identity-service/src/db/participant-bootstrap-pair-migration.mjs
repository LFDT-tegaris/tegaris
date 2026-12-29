import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { bootstrapCustodyGuardsSql } from './bootstrap-custody-guards.mjs';
import { invitationGuardsSql } from './invitation-guards.mjs';
import { participantBootstrapInviteeGuardsSql } from './participant-bootstrap-invitee-guards.mjs';
import { platformRecoveryResourceSql } from './platform-recovery-lease-guards.mjs';

/** Add only the security owners of the pair schema to its new Drizzle migration. */
export async function projectParticipantBootstrapPair(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  if (
    (schema.match(/CREATE TABLE /gu) ?? []).length !== 1 ||
    !schema.includes('CREATE TABLE "control"."participant_bootstrap_invitee"') ||
    !schema.includes('"recipient_email"')
  )
    throw new Error('Unexpected Participant bootstrap schema');
  // Drizzle emits the referenced unique indexes after the new foreign keys.
  // PostgreSQL needs those keys first when it creates the constraints.
  const statements = schema.split('--> statement-breakpoint');
  const prerequisiteNames = [
    'session_principal_id_uq',
    'credential_principal_id_uq',
    'mfa_challenge_owner_id_uq',
    'bootstrap_participant_mandate_uq',
  ];
  const prerequisites = prerequisiteNames.map((name) => {
    const index = statements.findIndex((statement) => statement.includes(`"${name}"`));
    if (index < 0) throw new Error(`Missing Participant bootstrap prerequisite ${name}`);
    return statements.splice(index, 1)[0];
  });
  const firstForeignKey = statements.findIndex((statement) =>
    statement.includes('"bootstrap_invitee_custody_fk"'),
  );
  if (firstForeignKey < 0) throw new Error('Missing Participant bootstrap foreign keys');
  statements.splice(firstForeignKey, 0, ...prerequisites);
  const orderedSchema = statements.join('--> statement-breakpoint');
  const grants = `
ALTER TABLE control.participant_bootstrap_invitee FORCE ROW LEVEL SECURITY;
GRANT SELECT,INSERT,UPDATE ON control.participant_bootstrap_invitee TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT SELECT ON control.participant_bootstrap_invitee TO openpc_control_reader,openpc_control_worker,openpc_backup_operator;
GRANT SELECT,INSERT,UPDATE,DELETE ON control.participant_bootstrap_invitee TO openpc_control_maintenance;
`;
  const migrationContext = `SELECT openpc.set_request_context('PARTICIPANT',
    '018f0000-0000-7000-8000-000000000101'::uuid,
    '018f0000-0000-7000-8000-000000000201'::uuid,
    '018f0000-0000-7000-8000-000000000301'::uuid,
    'ACT-IDENTITY_CREATE_SESSION-V1',true);`;
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  await writeFile(
    path,
    `-- Generated from the Participant bootstrap pair schema and security owners.\nSET ROLE openpc_control_owner;\n${migrationContext}\n${orderedSchema}\n${grants}\n${bootstrapCustodyGuardsSql}\n${invitationGuardsSql}\n${participantBootstrapInviteeGuardsSql}\n${platformRecoveryResourceSql}\n`,
    'utf8',
  );
}
