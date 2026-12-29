import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  selectNewControlMigration,
  assertUnprojectedControlMigration,
} from './control-migration-generation.mjs';
import { contractAdministrationCatalogueRegistrationSql } from '../../../control-api/src/configuration/contract-abi/catalogue-registration.ts';

/** Data-only registration through the existing identity migration owner. */
export async function projectContractCatalogue(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((n) => n.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_contract_administration_catalogues\.sql$/u.test(name))
    throw Error('Unexpected catalogue migration');
  const path = new URL(name, directory),
    source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(source))
    throw Error('Expected empty custom migration');
  if ((await readFile(path, 'utf8')) !== source) throw Error('Migration changed concurrently');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\nSET ROLE openpc_control_owner;\n${contractAdministrationCatalogueRegistrationSql()}\n`,
  );
}
