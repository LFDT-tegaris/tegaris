import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  selectNewControlMigration,
  assertUnprojectedControlMigration,
} from './control-migration-generation.mjs';
import { foundationReviewRenewalGuardsSql } from './foundation-review-renewal-guards.mjs';
import { mutationResumeGuardsSql } from './mutation-resume-guards.mjs';

/** Project only renewal admission/completion; historical SQL remains immutable. */
export async function projectFoundationReviewRenewal(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((n) => n.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_foundation_review_renewal\.sql$/u.test(name))
    throw Error('Unexpected review renewal migration');
  const path = new URL(name, directory),
    scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw Error('Expected empty custom migration');
  if ((await readFile(path, 'utf8')) !== scaffold) throw Error('Migration changed concurrently');
  await writeFile(path, renderFoundationReviewRenewal());
}

/** Deterministic scoped projection, also usable by source/SQL verification. */
export function renderFoundationReviewRenewal() {
  const functions = [
    'openpc.enforce_mutation_resume()',
    'openpc.require_completed_mutation_resume()',
  ].map((identity) => {
    const prefix = 'CREATE OR REPLACE FUNCTION ' + identity;
    const pieces = mutationResumeGuardsSql.split(prefix);
    const end = pieces[1]?.indexOf('\nEND $$;') ?? -1;
    if (pieces.length !== 2 || end < 0) throw Error('Ambiguous renewal function');
    return prefix + pieces[1].slice(0, end + '\nEND $$;'.length);
  });
  return `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
SET ROLE openpc_control_owner;
${foundationReviewRenewalGuardsSql}
${functions.join('\n')}
REVOKE ALL ON FUNCTION openpc.assert_foundation_review_renewal(control.mutation_candidate) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.assert_foundation_review_renewal(control.mutation_candidate)
 TO openpc_control_runtime,openpc_control_platform_runtime;
`;
}
