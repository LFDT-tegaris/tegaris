import { readFile, readdir, writeFile } from 'node:fs/promises';
import { mutationResumeGuardsSql } from './mutation-resume-guards.mjs';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';

export async function projectProviderUpdateContinuation(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_provider_update_continuation\.sql$/u.test(name))
    throw Error('Unexpected migration');
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw Error('Expected empty custom migration');
  const prefix =
    'CREATE OR REPLACE FUNCTION openpc.assert_mutation_resume_no_effect(candidate_id uuid)';
  if (mutationResumeGuardsSql.split(prefix).length !== 2) throw Error('Ambiguous resume guard');
  const start = mutationResumeGuardsSql.indexOf(prefix);
  const end = mutationResumeGuardsSql.indexOf('\nEND $$;', start);
  if (end < start || (await readFile(path, 'utf8')) !== scaffold)
    throw Error('Resume migration changed');
  await writeFile(
    path,
    '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\nSET ROLE openpc_control_owner;\n' +
      mutationResumeGuardsSql.slice(start, end + '\nEND $$;'.length) +
      '\n',
  );
}
