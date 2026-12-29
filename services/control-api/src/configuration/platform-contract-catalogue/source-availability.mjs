import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from '../../../../identity-service/src/db/control-migration-generation.mjs';

// Only the availability of the caller's own mapped source crosses this
// boundary. The Root binding is derived from that mapping, never an argument;
// Restore the previous scope before returning. An error rolls the local setting back.
export const platformAllocationSourceAvailabilitySql = `
GRANT SELECT ON control.platform_contract_projection,control.platform_contract_allocation,
 control.platform_contract_version,control.platform_contract TO openpc_control_owner;
CREATE OR REPLACE FUNCTION openpc.platform_allocation_source_active(binding uuid)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog SET row_security=on AS $$
DECLARE root_id uuid; version_id uuid; available boolean;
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
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM set_config('openpc.platform_catalogue_context_id',root_id::text,true);
 SELECT version.state='ACTIVE' AND contract.state='ACTIVE' INTO available
 FROM control.platform_contract_version version
 JOIN control.platform_contract contract ON contract.platform_context_id=version.platform_context_id
   AND contract.platform_contract_id=version.platform_contract_id
 WHERE version.platform_context_id=root_id AND version.platform_contract_version_id=version_id;
 PERFORM set_config('openpc.platform_catalogue_context_id',coalesce(prior_scope,''),true);
 RETURN coalesce(available,false);
END $$;
ALTER FUNCTION openpc.platform_allocation_source_active(uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.platform_allocation_source_active(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.platform_allocation_source_active(uuid)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader,openpc_control_platform_runtime;
`;

export async function projectSourceAvailabilityMigration(name) {
  const directory = new URL('../../../../../migrations/postgres/control-api/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((x) => x.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_allocation_source_availability\.sql$/u.test(name))
    throw Error('Unexpected source availability migration');
  const path = new URL(name, directory),
    source = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(source);
  const statements = source
    .split('--> statement-breakpoint')
    .map((x) => x.trim())
    .filter(Boolean);
  if (
    statements.length !== 2 ||
    !statements.every((x) =>
      /^ALTER POLICY "allocation_recipient_read" ON "control"\."platform_contract_(?:allocation|projection)" TO /u.test(
        x,
      ),
    )
  )
    throw Error('Expected only the generated owner recipient read policies');
  await writeFile(
    path,
    source +
      '\n--> statement-breakpoint\n-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT\n' +
      platformAllocationSourceAvailabilitySql,
  );
}
