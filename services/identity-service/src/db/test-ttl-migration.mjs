import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { qaSessionDurationGuardsSql } from './qa-duration-profile-guards.mjs';
import { mfaChallengeResourceGuardsSql } from './mfa-challenge-resource-guards.mjs';
import { testTtlWorkflowGuardsSql } from './test-ttl-workflow-guards.mjs';

/** Append only the affected guards to the exact new generated schema migration. */
export async function projectTestTtlPolicy(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  if (
    schema.includes('CREATE TABLE ') ||
    schema.includes('DROP TABLE ') ||
    !schema.includes('"session" ADD COLUMN "duration_policy_digest"') ||
    !schema.includes('"mfa_challenge" ADD COLUMN "answer_expires_at"') ||
    !schema.includes('"mutation_candidate" ADD COLUMN "duration_policy_digest"') ||
    !schema.includes('"approval_request" ADD COLUMN "duration_policy_digest"')
  )
    throw new Error('Unexpected local test TTL migration');
  if ((await readFile(path, 'utf8')) !== schema) throw new Error('Drizzle migration changed');
  await writeFile(
    path,
    `-- Generated from the local test duration schema and affected guards.\nSET ROLE openpc_control_owner;\nSELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);\n${schema}\n${qaSessionDurationGuardsSql}\n${mfaChallengeResourceGuardsSql}\n${testTtlWorkflowGuardsSql}\n`,
  );
}
