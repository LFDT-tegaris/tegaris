import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { identityEnvelopeRecoveryGuardsSql } from './identity-envelope-recovery-guards.mjs';
import { identityEnvelopeRecoveryLeaseGuardsSql } from './identity-envelope-recovery-lease-guards.mjs';
import { workloadCredentialContinuationScopeSql } from './workload-credential-successor.mjs';

const signatures = new Map([
  ['identity_envelope_recovery_pending_source_current', 'uuid,uuid,uuid,jsonb'],
  ['identity_envelope_recovery_source_current', 'uuid'],
  ['lock_identity_envelope_recovery_enrollment', 'uuid'],
  ['identity_envelope_recovery_installation_source_current', 'uuid'],
  ['guard_identity_envelope_recovery_installation', ''],
  ['is_platform_recovery_executor', 'uuid'],
  ['identity_envelope_recovery_old_selection_current', 'uuid'],
  ['identity_envelope_recovery_proofs_current', 'control.platform_recovery_case,uuid'],
  ['fence_identity_envelope_recovery_issuer', 'uuid,uuid'],
  ['identity_envelope_recovery_rotation_selection_current', 'uuid,jsonb'],
  ['identity_envelope_recovery_binding_current', 'uuid,jsonb,jsonb'],
  ['identity_envelope_recovery_lease_current', 'uuid'],
]);

/** Closed function-only projection of the owning recovery guards. The Drizzle
 * custom scaffold/journal supplies ordering; no historical migration is edited
 * and the unrelated broad security tail is deliberately not regenerated. */
export function renderIdentityEnvelopeIssuerReplacementGuardMigration(scaffold) {
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Issuer replacement requires an empty new Drizzle custom scaffold');
  const body = identityEnvelopeRecoveryGuardsSql + identityEnvelopeRecoveryLeaseGuardsSql;
  const observed = new Map();
  for (const match of body.matchAll(
    /^CREATE OR REPLACE FUNCTION openpc\.([a-z_]+)\(([^)]*)\)\s*RETURNS/gmu,
  )) {
    const args = match[2].trim()
      ? match[2]
          .split(',')
          .map((arg) => {
            const value = /^p_[a-z_]+\s+(uuid|jsonb|control\.platform_recovery_case)$/u.exec(
              arg.trim(),
            );
            if (!value) throw new Error('Unexpected owning function argument');
            return value[1];
          })
          .join(',')
      : '';
    if (observed.has(match[1]) || signatures.get(match[1]) !== args)
      throw new Error('Unexpected owning recovery function signature');
    observed.set(match[1], args);
  }
  if (observed.size !== signatures.size) throw new Error('Incomplete owning recovery functions');
  const owners = [...signatures]
    .map(([name, args]) => `ALTER FUNCTION openpc.${name}(${args}) OWNER TO openpc_control_owner;`)
    .join('\n');
  return `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n-- Closed independent issuer replacement projection; legacy objects remain immutable.\n${body}\n${owners}\n`;
}

export async function projectIdentityEnvelopeIssuerReplacementGuardMigration(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  if (!/^[0-9]{4}_identity_envelope_issuer_replacement\.sql$/u.test(name))
    throw new Error('Unexpected issuer replacement migration name');
  const path = new URL(name, directory);
  const before = await readFile(path, 'utf8');
  const generated = renderIdentityEnvelopeIssuerReplacementGuardMigration(before);
  if ((await readFile(path, 'utf8')) !== before) throw new Error('Drizzle scaffold changed');
  await writeFile(path, generated, 'utf8');
}

/** Purpose-separated normal-continuation lookup. No business rows or prior DDL. */
export function renderIdentityEnvelopeContinuationScopeMigration(scaffold) {
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Continuation scope requires an empty new Drizzle scaffold');
  return `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- V1 continuation eligibility is separate from V2 independent replacement.
${workloadCredentialContinuationScopeSql}
ALTER FUNCTION openpc.read_workload_credential_continuation_scope() OWNER TO openpc_control_owner;
`;
}
export async function projectIdentityEnvelopeContinuationScopeMigration(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  const names = (await readdir(directory)).filter((value) => value.endsWith('.sql'));
  selectNewControlMigration(['--new-migration', name], names);
  if (!/^[0-9]{4}_identity_envelope_continuation_scope\.sql$/u.test(name))
    throw new Error('Unexpected continuation scope migration name');
  const path = new URL(name, directory),
    before = await readFile(path, 'utf8');
  const generated = renderIdentityEnvelopeContinuationScopeMigration(before);
  if ((await readFile(path, 'utf8')) !== before) throw new Error('Drizzle scaffold changed');
  await writeFile(path, generated, 'utf8');
}
