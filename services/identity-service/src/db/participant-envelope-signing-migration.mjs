import { readFile, readdir, writeFile } from 'node:fs/promises';
import { assertUnprojectedControlMigration, selectNewControlMigration } from './control-migration-generation.mjs';
import { businessSigningGuardsSql } from './business-signing-guards.mjs';
import { identityEnvelopeSelectionGuardsSql } from './identity-envelope-selection-guards.mjs';
import { identityEnvelopeProposalGuardsSql } from './identity-envelope-proposal-guards.mjs';
import { identityEnvelopeActivationGuardsSql } from './identity-envelope-activation-guards.mjs';

/** Keep the generated constraint delta and rebind only affected owning guards. */
export async function projectParticipantEnvelopeSigning(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(['--new-migration', name], (await readdir(directory)).filter((value) => value.endsWith('.sql')));
  if (!/^[0-9]{4}_participant_envelope_signing\.sql$/u.test(name)) throw new Error('Unexpected Participant envelope migration');
  const path = new URL(name, directory), base = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(base);
  const expected = new Set(['business_signing_key_purpose_ck', 'business_signing_key_envelope_epochs_ck', 'identity_envelope_signing_grant_purpose_ck', 'identity_envelope_signing_profile_exact_ck']);
  const statements = [...base.matchAll(/ALTER TABLE[\s\S]*?;/gu)];
  if (statements.length !== 8 || statements.some(([statement]) => {
    const match = statement.match(/(?:DROP|ADD) CONSTRAINT "([^"]+)"/u);
    return !match || !expected.has(match[1]);
  })) throw new Error('Unrelated Participant envelope schema drift');
  const functions = [
    [businessSigningGuardsSql, 'check_business_signing_trust'],
    [identityEnvelopeSelectionGuardsSql, 'guard_identity_envelope_signing_selection'],
    [identityEnvelopeProposalGuardsSql, 'guard_identity_envelope_proposal'],
    [identityEnvelopeActivationGuardsSql, 'identity_envelope_activation_authority_current'],
    [identityEnvelopeActivationGuardsSql, 'guard_identity_envelope_activation'],
  ].map(([source, functionName]) => {
    const prefix = `CREATE OR REPLACE FUNCTION openpc.${functionName}(`;
    const parts = source.split(prefix), end = parts[1]?.indexOf('\nEND $$;') ?? -1;
    if (parts.length !== 2 || end < 0) throw new Error(`Ambiguous Participant guard: ${functionName}`);
    return prefix + parts[1].slice(0, end + '\nEND $$;'.length);
  });
  await writeFile(path, `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n-- Participant-owned envelope profile; retain old keys, profiles and signed history.\nSET ROLE openpc_control_owner;\n${base}\n${functions.join('\n')}\n`);
}

/** Repair the live activation guard without changing applied migrations or trust. */
export async function projectParticipantEnvelopeActivationBinding(name) {
  return projectEnvelopeGuard(name, 'participant_envelope_activation_binding', identityEnvelopeActivationGuardsSql, 'guard_identity_envelope_activation');
}

export async function projectParticipantEnvelopeActivationScope(name) {
  return projectEnvelopeGuard(name, 'participant_envelope_activation_scope', identityEnvelopeProposalGuardsSql, 'guard_identity_envelope_representation');
}

async function projectEnvelopeGuard(name, suffix, source, functionName) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(['--new-migration', name], (await readdir(directory)).filter((value) => value.endsWith('.sql')));
  if (!new RegExp(`^[0-9]{4}_${suffix}\\.sql$`, 'u').test(name)) throw new Error('Unexpected activation guard migration');
  const path = new URL(name, directory), base = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(base);
  if (base.replace(/--[^\n]*/gu, '').trim()) throw new Error('Activation binding migration must be guard-only');
  const prefix = `CREATE OR REPLACE FUNCTION openpc.${functionName}(`;
  const parts = source.split(prefix), end = parts[1]?.indexOf('\nEND $$;') ?? -1;
  if (parts.length !== 2 || end < 0) throw new Error('Ambiguous activation binding guard');
  await writeFile(path, `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n-- Correct activation guard binding; preserve all authority and signed bytes.\nSET ROLE openpc_control_owner;\n${prefix}${parts[1].slice(0, end + '\nEND $$;'.length)}\n`);
}
