/** Historical native ancestry only. Current authorization belongs to callers. */
export const runtimeCapsuleSourceSql = `
CREATE OR REPLACE FUNCTION openpc.runtime_capsule_activation_source(target uuid,capsule text)
RETURNS TABLE(original_work_id uuid,base_capsule_digest text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
BEGIN
 PERFORM openpc.assert_request_context(false);
 IF target IS NULL OR capsule IS NULL OR capsule !~ '^sha256:[0-9a-f]{64}$'
 THEN RETURN; END IF;
 RETURN QUERY
 WITH candidate AS (
  SELECT o.configuration_work_id work_id,o.capsule_digest base_digest
  FROM control.runtime_activation_observation o
  WHERE o.participant_id=openpc.current_participant_id() AND o.privacy_domain_id=openpc.current_privacy_domain_id()
   AND o.runtime_target_id=target AND o.capsule_digest=capsule
  UNION ALL
  SELECT r.original_work_id,'sha256:'||(r.source_proof->'source'->>'capsule_digest')
  FROM control.runtime_data_refresh_observation r
  JOIN control.configuration_work w ON w.configuration_work_id=r.original_work_id
   AND w.participant_id=r.participant_id AND w.privacy_domain_id=r.privacy_domain_id
  JOIN control.runtime_configuration_input i ON i.runtime_configuration_input_id=w.runtime_configuration_input_id
   AND i.participant_id=w.participant_id AND i.privacy_domain_id=w.privacy_domain_id
  WHERE r.participant_id=openpc.current_participant_id() AND r.privacy_domain_id=openpc.current_privacy_domain_id()
   AND r.runtime_target_id=target AND r.capsule_digest=capsule
   AND r.source_proof->'source'=jsonb_build_object(
    'runtime_configuration_input_id',i.runtime_configuration_input_id::text,
    'configuration_digest',encode(i.configuration_digest,'hex'),
    'module_installation_id',i.module_installation_id::text,
    'module_configuration_generation_id',i.module_configuration_generation_id::text,
    'runtime_configuration_generation_id',w.runtime_configuration_generation_id::text,
    'capsule_digest',r.source_proof->'source'->>'capsule_digest',
    'xds_version_digest',substring(w.xds_version_digest from 8),
    'predecessor_capsule_digest',substring(w.predecessor_digest from 8),
    'original_work_id',w.configuration_work_id::text,'original_operation_id',w.operation_id::text,
    'original_execution_attempt_id',w.execution_attempt_id::text)
   AND r.source_proof->>'policyGenerationDigest'=substring(w.policy_generation_digest from 8)
   AND r.source_proof->>'capsuleDigest'=substring(r.capsule_digest from 8)
   AND r.source_proof->>'originalReceiptDigest'=encode(sha256(r.activation_receipt),'hex')
   AND r.source_proof->>'originalTokenDigest'=encode(sha256(r.activation_token),'hex')
 ), admitted AS (
  SELECT c.work_id,c.base_digest FROM candidate c
  JOIN control.runtime_activation_observation o ON o.configuration_work_id=c.work_id AND o.capsule_digest=c.base_digest
  JOIN control.configuration_work w ON w.configuration_work_id=o.configuration_work_id
   AND w.participant_id=o.participant_id AND w.privacy_domain_id=o.privacy_domain_id
   AND w.operation_id=o.operation_id AND w.execution_attempt_id=o.execution_attempt_id
   AND w.runtime_configuration_generation_id=o.runtime_configuration_generation_id
   AND w.runtime_target_id=o.runtime_target_id AND w.generation_digest=o.generation_digest
   AND w.xds_version_digest=o.xds_version_digest AND w.result_receipt_digest=o.activation_receipt_digest
  JOIN control.runtime_configuration_generation g ON g.runtime_configuration_generation_id=w.runtime_configuration_generation_id
   AND g.participant_id=w.participant_id AND g.privacy_domain_id=w.privacy_domain_id
   AND g.runtime_target_id=target AND g.generation_digest=w.generation_digest
   AND g.predecessor_digest IS NOT DISTINCT FROM w.predecessor_digest
   AND g.policy_generation_digest=w.policy_generation_digest
  JOIN control.runtime_configuration_input input ON input.runtime_configuration_input_id=w.runtime_configuration_input_id
   AND input.participant_id=w.participant_id AND input.privacy_domain_id=w.privacy_domain_id
   AND 'sha256:'||encode(input.configuration_digest,'hex')=w.configuration_digest
  WHERE o.participant_id=openpc.current_participant_id() AND o.privacy_domain_id=openpc.current_privacy_domain_id()
   AND o.runtime_target_id=target AND w.work_kind='RUNTIME_ACTIVATION' AND w.state='COMPLETED'
   AND w.execution_started_at IS NOT NULL AND w.execution_attempt_id IS NOT NULL
 ) SELECT a.work_id,a.base_digest FROM admitted a WHERE (SELECT count(*) FROM admitted)=1;
END $$;
ALTER FUNCTION openpc.runtime_capsule_activation_source(uuid,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.runtime_capsule_activation_source(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_capsule_activation_source(uuid,text)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;
DROP POLICY IF EXISTS runtime_capsule_source_owner_read ON control.runtime_data_refresh_observation;
CREATE POLICY runtime_capsule_source_owner_read ON control.runtime_data_refresh_observation
 FOR SELECT TO openpc_control_owner USING(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id() IN (
   'ACT-RELEASE_BUNDLES_READ_RESOURCE-V1','ACT-ACTIVATION_OCCURRENCES_CREATE_RESOURCE-V1',
   'ACT-ACTIVATION_OCCURRENCES_READ_RESOURCE-V1','ACT-ACTIVATION_OCCURRENCES_UPDATE_RESOURCE-V1',
   'ACT-POLICY_ACTIVATE_RELEASE-V1','ACT-POLICY_ROLLBACK_RELEASE-V1',
   'ACT-RUNTIME_TARGETS_READ_RESOURCE-V1','ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1',
   'ACT-CIGL_ANALYSES_READ_RESOURCE-V1','ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1',
   'ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1'));
`;
