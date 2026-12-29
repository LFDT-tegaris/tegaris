import { readFile, readdir, writeFile } from 'node:fs/promises';
import { preparationGuardsSql } from './preparation-guards.mjs';
import {
  selectNewControlMigration,
  assertUnprojectedControlMigration,
} from '../../../identity-service/src/db/control-migration-generation.mjs';

export async function projectProviderPreparationMigration(name) {
  const directory = new URL('../../../../migrations/postgres/control-api/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_provider_preparation_custody\.sql$/u.test(name))
    throw Error('Unexpected migration');
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw Error('Expected empty custom migration');
  const functionSql = (name) => {
    const prefix = `CREATE OR REPLACE FUNCTION openpc.${name}()`;
    if (preparationGuardsSql.split(prefix).length !== 2) throw Error('Ambiguous provider guard');
    const start = preparationGuardsSql.indexOf(prefix);
    const end = preparationGuardsSql.indexOf('\nEND $$;', start);
    if (end < start) throw Error('Incomplete provider guard');
    return preparationGuardsSql.slice(start, end + '\nEND $$;'.length);
  };
  const start = preparationGuardsSql.indexOf('-- Work is inserted before the candidate');
  const end = preparationGuardsSql.indexOf(
    '\nDROP TRIGGER IF EXISTS configuration_preparation_fence',
    start,
  );
  if (start < 0 || end < start) throw Error('Provider trigger declarations unavailable');
  if ((await readFile(path, 'utf8')) !== scaffold) throw Error('Migration changed');
  await writeFile(
    path,
    '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n' +
      [
        functionSql('guard_policy_generation_history'),
        functionSql('guard_configuration_preparation'),
        preparationGuardsSql.slice(start, end),
      ].join('\n\n') +
      '\n',
  );
}
