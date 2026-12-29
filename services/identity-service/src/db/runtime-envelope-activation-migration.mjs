import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { identityEnvelopeProposalGuardsSql } from './identity-envelope-proposal-guards.mjs';
import { identityEnvelopeActivationGuardsSql } from './identity-envelope-activation-guards.mjs';

/** Rebind existing trigger functions only. No historical envelope or journal
 * changes, new signing trust, recovery workflow or applied migration rewrite. */
export async function projectRuntimeEnvelopeActivation(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_envelope_activation\.sql$/u.test(name))
    throw new Error('Unexpected runtime activation migration');
  const path = new URL(name, directory),
    scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Runtime activation projection requires an empty custom migration');
  const functions = [
    [identityEnvelopeProposalGuardsSql, 'guard_identity_envelope_proposal'],
    [identityEnvelopeProposalGuardsSql, 'require_identity_envelope_proposal'],
    [identityEnvelopeActivationGuardsSql, 'guard_identity_envelope_activation'],
  ].map(([source, name]) => {
    const prefix = `CREATE OR REPLACE FUNCTION openpc.${name}(`,
      parts = source.split(prefix);
    const end = parts[1]?.indexOf('\nEND $$;') ?? -1;
    if (parts.length !== 2 || end < 0) throw new Error(`Ambiguous activation declaration: ${name}`);
    return prefix + parts[1].slice(0, end + '\nEND $$;'.length);
  });
  if ((await readFile(path, 'utf8')) !== scaffold)
    throw new Error('Runtime activation scaffold changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Explicit target-scoped runtime activation, source currentness and pinned proof freshness.
SET ROLE openpc_control_owner;
${functions.join('\n')}
`,
  );
}
