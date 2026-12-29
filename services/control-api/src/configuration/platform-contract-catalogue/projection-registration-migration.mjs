import { readFile, readdir, writeFile } from 'node:fs/promises';
import { contractRegistrationGuardsSql } from '../preparation-guards.mjs';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from '../../../../identity-service/src/db/control-migration-generation.mjs';

/** Forward correction of two registration owners only. No table, trigger,
 * permission, historical migration or existing business row is rewritten. */
export function renderProjectionRegistrationMigration(customSql) {
  if (!customSql.includes('Custom SQL migration') || customSql.replace(/--[^\n]*/gu, '').trim())
    throw Error('Expected a new empty Drizzle custom migration');
  const functions = ['logical_contract_asset', 'abi_artifact'].map((table) => {
    const prefix = `CREATE OR REPLACE FUNCTION openpc.guard_${table}_registration()`;
    if (contractRegistrationGuardsSql.split(prefix).length !== 2)
      throw Error('Expected one current registration owner');
    const start = contractRegistrationGuardsSql.indexOf(prefix),
      end = contractRegistrationGuardsSql.indexOf('\nEND $$;', start);
    if (end < start) throw Error('Incomplete registration owner');
    return contractRegistrationGuardsSql.slice(start, end + '\nEND $$;'.length);
  });
  return '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n' + functions.join('\n\n') + '\n';
}

export async function projectProjectionRegistrationMigration(name) {
  const directory = new URL('../../../../../migrations/postgres/control-api/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_platform_allocation_registration_owner\.sql$/u.test(name))
    throw Error('Unexpected allocation registration migration');
  const path = new URL(name, directory),
    source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  await writeFile(path, renderProjectionRegistrationMigration(source));
}

/** Preserve the exact Drizzle DDL and append only the binding's current owner. */
export async function projectCatalogueVersionBindingMigration(name) {
  const directory = new URL('../../../../../migrations/postgres/control-api/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_catalogue_version_bindings\.sql$/u.test(name))
    throw Error('Unexpected catalogue version binding migration');
  const path = new URL(name, directory),
    source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  const statements = source
    .split('--> statement-breakpoint')
    .map((x) => x.trim())
    .filter(Boolean);
  if (
    statements.length !== 5 ||
    !statements.every(
      (x) =>
        x.startsWith('ALTER TABLE "control"."contract_runtime_binding" ') ||
        x.startsWith('CREATE UNIQUE INDEX "runtime_binding_'),
    ) ||
    !source.includes('ADD COLUMN "catalogue_version_id" uuid;') ||
    !source.includes(
      'WHERE "control"."contract_runtime_binding"."catalogue_version_id" is null;',
    ) ||
    !source.includes(
      'WHERE "control"."contract_runtime_binding"."catalogue_version_id" is not null;',
    )
  )
    throw Error('Expected only generated catalogue version binding DDL');
  const prefix = 'CREATE OR REPLACE FUNCTION openpc.guard_contract_runtime_binding_registration()',
    start = contractRegistrationGuardsSql.indexOf(prefix),
    end = contractRegistrationGuardsSql.indexOf('\nEND $$;', start);
  if (start < 0 || end < start || contractRegistrationGuardsSql.split(prefix).length !== 2)
    throw Error('Expected the current binding registration owner');
  await writeFile(
    path,
    source +
      '\n--> statement-breakpoint\n-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n' +
      contractRegistrationGuardsSql.slice(start, end + '\nEND $$;'.length) +
      '\n',
  );
}
