import {
  explorerOidcContextDefinition,
  explorerOidcContextGrants,
} from './explorer-oidc-context-guards.mjs';
import { isDeepStrictEqual } from 'node:util';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';

const loginTables = ['explorer_authorization', 'explorer_login_flow', 'explorer_verified_login'];
const walletTables = [
  'explorer_wallet_challenge',
  'explorer_wallet_invitation',
  'explorer_wallet_request',
  'explorer_wallet_verification',
];
const explorerTables = [...loginTables, ...walletTables];

export const isExplorerIdentityTable = (table) => explorerTables.includes(table);

export async function projectExplorerIdentityStorage(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!name.endsWith('_explorer_identity_storage.sql')) {
    throw new Error('Unexpected Explorer Identity migration');
  }
  const path = new URL(name, directory);
  const source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  // Existing hand-projected checks differ from the preceding Drizzle snapshot.
  // Preserve them in both SQL and metadata when generating Explorer's migration.
  const retainedChecks = {
    participant_invitation_token: 'invitation_token_authority_ck',
    mutation_candidate: 'mutation_candidate_catalog_operation_ck',
  };
  const number = name.slice(0, 4);
  const previousNumber = String(Number(number) - 1).padStart(number.length, '0');
  const snapshotPath = new URL(`meta/${number}_snapshot.json`, directory);
  const [snapshot, previous] = await Promise.all([
    readFile(snapshotPath, 'utf8').then(JSON.parse),
    readFile(new URL(`meta/${previousNumber}_snapshot.json`, directory), 'utf8').then(JSON.parse),
  ]);
  if (snapshot.prevId !== previous.id)
    throw new Error('Explorer Identity snapshot lineage mismatch');
  const isRetainedCheck = (statement) =>
    Object.entries(retainedChecks).some(([table, check]) =>
      ['DROP', 'ADD'].some((operation) =>
        statement.startsWith(`ALTER TABLE "control"."${table}" ${operation} CONSTRAINT "${check}"`),
      ),
    );
  const expectedStatements =
    /^(?:CREATE TABLE|ALTER TABLE|CREATE (?:UNIQUE )?INDEX "[^"]+" ON|CREATE POLICY "[^"]+" ON) "control"\."([^"]+)"/u;
  const statements = source
    .split('--> statement-breakpoint')
    .map((statement) => statement.trim())
    .filter((statement) => statement && !isRetainedCheck(statement));
  if (
    statements.some(
      (statement) => !isExplorerIdentityTable(statement.match(expectedStatements)?.[1]),
    ) ||
    explorerTables.some((table) => !source.includes(`CREATE TABLE "control"."${table}"`))
  ) {
    throw new Error('Explorer Identity migration contains unrelated schema changes');
  }
  for (const [table, check] of Object.entries(retainedChecks)) {
    const key = `control.${table}`;
    const oldCheck = previous.tables[key]?.checkConstraints[check];
    if (!oldCheck || !snapshot.tables[key]?.checkConstraints[check]) {
      throw new Error('Existing check constraint missing from Explorer migration snapshots');
    }
    snapshot.tables[key].checkConstraints[check] = oldCheck;
  }
  const { id: _id, prevId: _prevId, tables: _tables, ...settings } = snapshot;
  const { id: _oldId, prevId: _oldPrevId, tables: _oldTables, ...oldSettings } = previous;
  const retainedTables = Object.fromEntries(
    Object.entries(snapshot.tables).filter(
      ([, table]) => table.schema !== 'control' || !isExplorerIdentityTable(table.name),
    ),
  );
  if (
    !isDeepStrictEqual(retainedTables, previous.tables) ||
    !isDeepStrictEqual(settings, oldSettings)
  ) {
    throw new Error('Explorer Identity snapshot contains unrelated changes');
  }
  const relations = (tables) => tables.map((table) => `control.${table}`).join(', ');
  const ownership = explorerTables
    .map((table) => `ALTER TABLE control.${table} OWNER TO openpc_control_owner;`)
    .join('\n');
  const forcedRls = explorerTables
    .map((table) => `ALTER TABLE control.${table} FORCE ROW LEVEL SECURITY;`)
    .join('\n');
  await writeFile(snapshotPath, JSON.stringify(snapshot, null, 2));
  await writeFile(
    path,
    `RESET ROLE;
DO $role$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'openpc_explorer_identity') THEN
    CREATE ROLE openpc_explorer_identity NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$role$;
${statements.join('--> statement-breakpoint\n')}
-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
${ownership}
SET ROLE openpc_control_owner;
${forcedRls}
REVOKE ALL ON ${relations(explorerTables)} FROM PUBLIC;
GRANT USAGE ON SCHEMA control TO openpc_explorer_identity;
GRANT SELECT, INSERT, UPDATE ON ${relations(explorerTables)} TO openpc_explorer_identity;
GRANT DELETE ON ${relations(loginTables)} TO openpc_explorer_identity;
`,
  );
}

export async function projectExplorerOidcContext(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  if (
    !name.endsWith('_explorer_oidc_context.sql') ||
    !/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold)
  ) {
    throw new Error('Explorer OIDC query requires a new empty custom migration');
  }
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
SET ROLE openpc_control_owner;
${explorerOidcContextDefinition}
RESET ROLE;
${explorerOidcContextGrants}
`,
  );
}
