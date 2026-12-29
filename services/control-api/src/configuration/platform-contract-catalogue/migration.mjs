import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from '../../../../identity-service/src/db/control-migration-generation.mjs';

const tables = [
  'platform_abi_artifact',
  'platform_contract',
  'platform_contract_version',
  'platform_contract_allocation',
  'platform_contract_projection',
];

/** Immutable source identities and source-linked projections are enforced in
 * SQL as well as the command owner. This supplies no actor permissions. */
export const platformCatalogueGuardsSql = `
CREATE FUNCTION openpc.guard_platform_contract_catalogue() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE before_row jsonb; after_row jsonb;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-DATA-6007-CATALOGUE-HISTORY-RETAINED'; END IF;
 IF current_setting('openpc.context_mode',true)<>'PARTICIPANT'
   OR NEW.platform_context_id::text IS DISTINCT FROM current_setting('openpc.platform_catalogue_context_id',true)
 THEN RAISE EXCEPTION 'PC-AUTH-0005-CATALOGUE-SCOPE'; END IF;
 IF TG_OP='INSERT' THEN RETURN NEW; END IF;
 before_row=to_jsonb(OLD); after_row=to_jsonb(NEW);
 IF TG_TABLE_NAME IN ('platform_abi_artifact','platform_contract_projection')
 THEN RAISE EXCEPTION 'PC-DATA-6007-CATALOGUE-SOURCE-IMMUTABLE'; END IF;
 IF TG_TABLE_NAME='platform_contract' THEN
   before_row=before_row-'display_name'-'state'-'revision'; after_row=after_row-'display_name'-'state'-'revision';
 ELSIF TG_TABLE_NAME='platform_contract_version' THEN
   before_row=before_row-'state'-'revision'; after_row=after_row-'state'-'revision';
 ELSIF TG_TABLE_NAME='platform_contract_allocation' THEN
   before_row=before_row-'method_signatures'-'event_signatures'-'state'-'revision';
   after_row=after_row-'method_signatures'-'event_signatures'-'state'-'revision';
 ELSE RAISE EXCEPTION 'PC-DATA-6007-CATALOGUE-TABLE'; END IF;
 IF before_row IS DISTINCT FROM after_row OR NEW.revision<>OLD.revision+1
 THEN RAISE EXCEPTION 'PC-DATA-6007-CATALOGUE-SOURCE-IMMUTABLE'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION openpc.guard_platform_contract_catalogue() FROM PUBLIC;
${tables
  .map(
    (table) => `ALTER TABLE control.${table} FORCE ROW LEVEL SECURITY;
CREATE TRIGGER platform_catalogue_guard BEFORE INSERT OR UPDATE OR DELETE ON control.${table}
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_platform_contract_catalogue();
GRANT SELECT,INSERT,UPDATE ON control.${table} TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT SELECT ON control.${table} TO openpc_control_reader,openpc_control_worker;`,
  )
  .join('\n')}
`;

export async function projectPlatformCatalogueMigration(name) {
  const directory = new URL('../../../../../migrations/postgres/control-api/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_platform_contract_catalogue\.sql$/u.test(name))
    throw Error('Unexpected catalogue migration');
  const path = new URL(name, directory),
    source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  const creates = [...source.matchAll(/CREATE TABLE "control"\."([a-z_]+)"/gu)]
    .map((match) => match[1])
    .sort();
  if (
    JSON.stringify(creates) !== JSON.stringify([...tables].sort()) ||
    /\b(?:DROP|TRUNCATE|DELETE FROM)\b/iu.test(source)
  )
    throw Error('Expected only the new catalogue schema');
  await writeFile(
    path,
    source +
      '\n--> statement-breakpoint\n-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n' +
      platformCatalogueGuardsSql,
  );
}
