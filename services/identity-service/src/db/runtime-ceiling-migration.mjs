import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { runtimeCeilingGuardsSql } from './runtime-ceiling-guards.mjs';
import { businessReceiptGuardsSql } from './business-receipt-guards.mjs';
import { receiptSigningAttemptGuardsSql } from './receipt-signing-attempt-guards.mjs';
import { platformEnvelopeScopeValidationGrantsSql } from './platform-envelope-scope-guards.mjs';

/** Replace lifetime uniqueness with the owning nonoverlap guard. All prior
 * immutable rows, receipt validation, RLS and operation contracts remain. */
export async function projectRuntimeCeilingReadmission(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_ceiling_readmission\.sql$/u.test(name))
    throw Error('Unexpected runtime ceiling readmission migration');
  const path = new URL(name, directory),
    schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const statements = schema
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.length !== 2 ||
    !statements[0].startsWith(
      'ALTER TABLE "control"."platform_runtime_ceiling" DROP CONSTRAINT "platform_runtime_ceiling_scope_uq"',
    ) ||
    !statements[1].startsWith(
      'CREATE INDEX "platform_runtime_ceiling_scope_interval_idx" ON "control"."platform_runtime_ceiling"',
    )
  )
    throw Error('Readmission schema contains unrelated changes');
  const prefix = 'CREATE OR REPLACE FUNCTION openpc.guard_runtime_ceiling()';
  const parts = runtimeCeilingGuardsSql.split(prefix),
    end = parts[1]?.indexOf('\nEND $$;') ?? -1;
  if (parts.length !== 2 || end < 0) throw Error('Ambiguous runtime ceiling guard');
  if ((await readFile(path, 'utf8')) !== schema) throw Error('Readmission scaffold changed');
  await writeFile(
    path,
    `-- Explicit independently approved admission after expiry; no historical row update.\nSET ROLE openpc_control_owner;\n${schema}\n-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n${prefix}${parts[1].slice(0, end + '\nEND $$;'.length)}\n`,
  );
}

/** Pure scope validator access for the existing receipt's invoker. */
export async function projectRuntimeCeilingScopeGrants(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_ceiling_scope_grants\.sql$/u.test(name))
    throw new Error('Unexpected runtime ceiling scope grant migration');
  const path = new URL(name, directory),
    scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Runtime ceiling scope grants require an empty custom migration');
  if ((await readFile(path, 'utf8')) !== scaffold) throw new Error('Scope grant scaffold changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Pure canonical scope validation only; no table access or business authority.
SET ROLE openpc_control_owner;
${platformEnvelopeScopeValidationGrantsSql}
`,
  );
}

/** Add only the missing canonical ceiling profile to ordinary atomic signing.
 * Retain payload, selection, authority, completion and lifecycle fences. */
export async function projectRuntimeCeilingSigningAttempt(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_ceiling_signing_attempt\.sql$/u.test(name))
    throw new Error('Unexpected runtime ceiling signing migration');
  const path = new URL(name, directory),
    scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Runtime ceiling signing requires an empty custom migration');
  const prefix = 'CREATE OR REPLACE FUNCTION openpc.guard_receipt_signing_attempt(';
  const parts = receiptSigningAttemptGuardsSql.split(prefix),
    end = parts[1]?.indexOf('\nEND $$;') ?? -1;
  if (parts.length !== 2 || end < 0) throw new Error('Ambiguous receipt signing declaration');
  if ((await readFile(path, 'utf8')) !== scaffold)
    throw new Error('Runtime ceiling signing scaffold changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Canonical runtime ceiling receipt admission only; no trust or business grants.
SET ROLE openpc_control_owner;
${prefix}${parts[1].slice(0, end + '\nEND $$;'.length)}
`,
  );
}

/** Add only the new immutable source and its exact receipt/profile admission. */
export async function projectRuntimeCeiling(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_ceiling\.sql$/u.test(name))
    throw new Error('Unexpected runtime ceiling migration');
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const statements = schema
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.filter((value) => value.startsWith('CREATE TABLE ')).length !== 1 ||
    statements.some((value) => !value.includes('"platform_runtime_ceiling"'))
  )
    throw new Error('Runtime ceiling migration contains unrelated schema changes');
  const functions = [
    'guard_business_profile_admission',
    'check_governed_configuration_receipt',
    'guard_business_receipt',
  ].map((name) => {
    const prefix = `CREATE OR REPLACE FUNCTION openpc.${name}(`;
    const parts = businessReceiptGuardsSql.split(prefix);
    const end = parts[1]?.indexOf('\nEND $$;') ?? -1;
    if (parts.length !== 2 || end < 0) throw new Error(`Ambiguous receipt declaration: ${name}`);
    return prefix + parts[1].slice(0, end + '\nEND $$;'.length);
  });
  if ((await readFile(path, 'utf8')) !== schema)
    throw new Error('Runtime ceiling scaffold changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Explicit first runtime ceiling; no grant, signing trust or active root is rewritten.
SET ROLE openpc_control_owner;
SELECT openpc.set_request_context('PARTICIPANT',uuidv7(),uuidv7(),uuidv7(),'ACT-IDENTITY_CREATE_SESSION-V1',true);
${schema}
${runtimeCeilingGuardsSql}
${functions.join('\n')}
`,
  );
}

/** Project only the owner guards changed by scoped admissions. */
export async function projectRuntimeCeilingScopedGrants(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_runtime_ceiling_scoped_grants\.sql$/u.test(name))
    throw Error('Unexpected scoped runtime ceiling migration');
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw Error('Scoped runtime ceiling requires an empty custom migration');
  const functions = ['check_runtime_ceiling_receipt', 'runtime_proposal_ceiling_bound'].map(
    (name) => {
      const prefix = `CREATE OR REPLACE FUNCTION openpc.${name}(`;
      const parts = runtimeCeilingGuardsSql.split(prefix);
      const end = parts[1]?.indexOf('\nEND $$;') ?? -1;
      if (parts.length !== 2 || end < 0) throw Error('Ambiguous runtime ceiling guard');
      return prefix + parts[1].slice(0, end + '\nEND $$;'.length);
    },
  );
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
SET ROLE openpc_control_owner;
--> statement-breakpoint
${functions.join('\n--> statement-breakpoint\n')}
`,
  );
}
