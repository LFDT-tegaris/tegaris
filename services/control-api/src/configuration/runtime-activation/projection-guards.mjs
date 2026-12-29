import { configurationErrorCodes } from '../persistence/types.ts';

/** Dependency comes from the native-validated immutable configuration, never a
 * caller-supplied switch. Existing indexed generations retain their FK/history. */
export const runtimeProjectionGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.runtime_configuration_requires_projection(bindings jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT CASE WHEN jsonb_typeof(bindings) IS DISTINCT FROM 'array' THEN true ELSE EXISTS(
  SELECT 1 FROM jsonb_array_elements(bindings) binding
   WHERE binding->>'kind' IN ('ProjectionPlan','ClientIndexerProfile','IndexerFinalityRule','IndexerAcquisitionConfiguration')) END
$$;
REVOKE ALL ON FUNCTION openpc.runtime_configuration_requires_projection(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_configuration_requires_projection(jsonb)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;

CREATE OR REPLACE FUNCTION openpc.guard_runtime_activation_projection()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE generation control.runtime_configuration_generation; bindings jsonb;
BEGIN
 IF NEW.work_kind<>'RUNTIME_ACTIVATION' THEN RETURN NEW; END IF;
 SELECT * INTO STRICT generation FROM control.runtime_configuration_generation g
 WHERE g.runtime_configuration_generation_id=NEW.runtime_configuration_generation_id
  AND g.participant_id=NEW.participant_id AND g.privacy_domain_id=NEW.privacy_domain_id
  AND g.runtime_target_id=NEW.runtime_target_id AND g.generation_digest=NEW.generation_digest;
 SELECT input.resource_bindings INTO STRICT bindings FROM control.runtime_configuration_input_current_metadata input
 WHERE input.participant_id=NEW.participant_id AND input.privacy_domain_id=NEW.privacy_domain_id
  AND 'sha256:'||encode(input.configuration_digest,'hex')=NEW.configuration_digest;
 IF openpc.runtime_configuration_requires_projection(bindings) IS DISTINCT FROM (generation.projection_plan_id IS NOT NULL)
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-PROJECTION-DEPENDENCY'; END IF;
 IF generation.projection_plan_id IS NOT NULL AND NOT EXISTS(
  SELECT 1 FROM jsonb_array_elements(bindings) binding JOIN control.projection_plan plan
   ON plan.projection_plan_id=generation.projection_plan_id AND plan.participant_id=NEW.participant_id
    AND plan.privacy_domain_id=NEW.privacy_domain_id AND plan.state IN ('VALIDATED','RUNNING') AND plan.readiness='READY'
   JOIN control.indexer_profile indexer ON indexer.indexer_profile_id=plan.indexer_profile_id
    AND indexer.participant_id=plan.participant_id AND indexer.privacy_domain_id=plan.privacy_domain_id
    AND indexer.state IN ('QUALIFIED','ACTIVE')
   WHERE binding->>'kind'='ProjectionPlan' AND binding->>'id'=plan.projection_plan_id::text
    AND binding->>'digest'=plan.plan_digest)
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-PROJECTION-INPUT'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION openpc.guard_runtime_activation_projection() FROM PUBLIC;
DROP TRIGGER IF EXISTS runtime_activation_projection_guard ON control.configuration_work;
CREATE TRIGGER runtime_activation_projection_guard BEFORE INSERT ON control.configuration_work
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_activation_projection();
`;
