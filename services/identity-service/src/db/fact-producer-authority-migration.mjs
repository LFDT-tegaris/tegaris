import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { runtimeCeilingGuardsSql } from './runtime-ceiling-guards.mjs';
import { factProducerAssignmentGuardsSql } from './fact-producer-assignment-guards.mjs';
import { identityEnvelopeActivationGuardsSql } from './identity-envelope-activation-guards.mjs';

/** Additive owner guards only: retain all applied migrations, signed scopes,
 * current identities and existing origin/approval/receipt protocols. */
export async function projectFactProducerAuthority(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_fact_producer_authority\.sql$/u.test(name))
    throw new Error('Unexpected Fact producer authority migration');
  const path = new URL(name, directory),
    scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Fact producer authority requires an empty custom migration');
  const functions = [
    [runtimeCeilingGuardsSql, 'fact_producer_ceiling_facet_valid'],
    [runtimeCeilingGuardsSql, 'check_runtime_ceiling_receipt'],
    [runtimeCeilingGuardsSql, 'runtime_scope_within_ceiling'],
    [runtimeCeilingGuardsSql, 'runtime_proposal_ceiling_current'],
    [identityEnvelopeActivationGuardsSql, 'guard_identity_envelope_activation'],
  ].map(([source, name]) => {
    const prefix = `CREATE OR REPLACE FUNCTION openpc.${name}(`;
    const parts = source.split(prefix);
    const end = parts[1]?.indexOf('\nEND $$;') ?? -1;
    if (parts.length !== 2 || end < 0) throw new Error(`Ambiguous authority declaration: ${name}`);
    return prefix + parts[1].slice(0, end + '\nEND $$;'.length);
  });
  if ((await readFile(path, 'utf8')) !== scaffold)
    throw new Error('Fact producer authority scaffold changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Exact-target service bound and ordinary governed workload assignment.
SET ROLE openpc_control_owner;
${functions.join('\n')}
REVOKE ALL ON FUNCTION openpc.fact_producer_ceiling_facet_valid(jsonb,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.fact_producer_ceiling_facet_valid(jsonb,uuid,uuid)
 TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;
${factProducerAssignmentGuardsSql}
`,
  );
}
