import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from '../../../../identity-service/src/db/control-migration-generation.mjs';

// A binding is the only input. Its own Participant/privacy projection derives
// the Root context and exact assigned version. No Root identity is caller supplied.
export const platformAllocationSourceMetadataSql = `
CREATE FUNCTION openpc.platform_allocation_source_metadata(binding uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog SET row_security=on AS $$
DECLARE root_id uuid; version_id uuid; metadata jsonb;
 prior_scope text := current_setting('openpc.platform_catalogue_context_id',true);
BEGIN
 PERFORM openpc.assert_request_context(false);
 SELECT allocation.platform_context_id,allocation.platform_contract_version_id INTO root_id,version_id
 FROM control.platform_contract_projection projection
 JOIN control.platform_contract_allocation allocation
   ON allocation.allocation_id=projection.allocation_id
     AND allocation.platform_context_id=projection.platform_context_id
     AND allocation.recipient_participant_id=projection.recipient_participant_id
     AND allocation.recipient_privacy_domain_id=projection.recipient_privacy_domain_id
 WHERE projection.recipient_participant_id=openpc.current_participant_id()
   AND projection.recipient_privacy_domain_id=openpc.current_privacy_domain_id()
   AND projection.runtime_binding_id=binding;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('openpc.platform_catalogue_context_id',root_id::text,true);
 SELECT jsonb_build_object('versionId','urn:openpc:resource:'||version.platform_contract_version_id::text,
   'versionLabel',version.version_label,'revision',version.revision::text,
   'state',version.state,'contractState',contract.state) INTO metadata
 FROM control.platform_contract_version version
 JOIN control.platform_contract contract ON contract.platform_context_id=version.platform_context_id
   AND contract.platform_contract_id=version.platform_contract_id
 WHERE version.platform_context_id=root_id AND version.platform_contract_version_id=version_id;
 PERFORM set_config('openpc.platform_catalogue_context_id',coalesce(prior_scope,''),true);
 RETURN metadata;
END $$;
ALTER FUNCTION openpc.platform_allocation_source_metadata(uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.platform_allocation_source_metadata(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.platform_allocation_source_metadata(uuid)
 TO openpc_control_runtime,openpc_control_reader;
`;

export async function projectSourceMetadataMigration(name) {
  const directory = new URL('../../../../../migrations/postgres/control-api/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((file) => file.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_allocation_source_metadata\.sql$/u.test(name))
    throw Error('Unexpected assigned source metadata migration');
  const path = new URL(name, directory),
    source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  if (!source.includes('Custom SQL migration') || source.replace(/--[^\n]*/gu, '').trim())
    throw Error('Expected a new empty Drizzle custom migration');
  await writeFile(
    path,
    '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n' + platformAllocationSourceMetadataSql,
  );
}
