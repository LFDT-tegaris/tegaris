import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  selectNewControlMigration,
  assertUnprojectedControlMigration,
} from './control-migration-generation.mjs';
import { mutationResumeGuardsSql } from './mutation-resume-guards.mjs';
/** Project only the affected function from its canonical owner. */
export async function projectSetupApprovalRenewal(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_setup_approval_renewal\.sql$/u.test(name))
    throw Error('Unexpected setup renewal migration');
  const path = new URL(name, directory),
    scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw Error('Expected empty custom migration');
  const start = 'CREATE OR REPLACE FUNCTION openpc.enforce_mutation_resume()';
  const parts = mutationResumeGuardsSql.split(start);
  if (parts.length !== 2) throw Error('Ambiguous renewal declaration');
  const end = parts[1].indexOf('\nEND $$;');
  if (end < 0) throw Error('Incomplete renewal declaration');
  if ((await readFile(path, 'utf8')) !== scaffold) throw Error('Migration changed');
  await writeFile(
    path,
    '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\nSET ROLE openpc_control_owner;\n' +
      start +
      parts[1].slice(0, end + '\nEND $$;'.length) +
      '\n',
  );
}
