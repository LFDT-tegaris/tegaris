import { runtimePublicationGrantsSql } from './runtime-publication-guards.mjs';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';

/** Only the mixed-profile source publication schema. No existing head or signed
 * artifact is rewritten and no authentication or invocation grant is created. */
export async function projectRuntimePublication(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_publication\.sql$/u.test(name))
    throw new Error('Unexpected runtime publication migration');
  const path = new URL(name, directory),
    schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const statements = schema
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.filter((value) => value.startsWith('CREATE TABLE ')).length !== 1 ||
    statements.some(
      (value) =>
        ![
          '"identity_runtime_snapshot_profile"',
          '"identity_runtime_snapshot"',
          '"identity_runtime_authority_set"',
        ].some((table) => value.includes(table)),
    )
  )
    throw new Error('Runtime publication migration contains unrelated schema changes');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Bounded signed human/workload profile registry. Preserve existing publications.
SET ROLE openpc_control_owner;
SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);
${schema}
${runtimePublicationGrantsSql}
`,
  );
}
