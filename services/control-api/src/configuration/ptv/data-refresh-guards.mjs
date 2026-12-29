import { configurationErrorCodes } from '../persistence/types.ts';

/** Native observation projection, like runtime_activation_observation. The
 * serving reader must independently verify original signed native custody and
 * current source leases; a SQL row or its sourceProof is never that authority. */
export const ptvDataRefreshGuardsSql = `
ALTER TABLE control.runtime_data_refresh_observation FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.runtime_data_refresh_observation FROM PUBLIC,openpc_control_runtime,openpc_control_reader;
GRANT SELECT ON control.runtime_data_refresh_observation TO openpc_control_reader;
GRANT SELECT,INSERT ON control.runtime_data_refresh_observation TO openpc_control_worker;
DROP POLICY IF EXISTS native_refresh_writer ON control.runtime_data_refresh_observation;
CREATE POLICY native_refresh_writer ON control.runtime_data_refresh_observation FOR INSERT TO openpc_control_worker
 WITH CHECK(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1');

-- A flat original-work link, not a new authority or an ancestry graph walk.
CREATE OR REPLACE FUNCTION openpc.runtime_data_refresh_descendant_current(
 pid uuid,privacy uuid,target uuid,original_work uuid,base_capsule text)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT openpc.matches_participant(pid) AND openpc.matches_privacy(privacy) AND EXISTS(
  SELECT 1 FROM control.runtime_data_refresh_observation r JOIN control.runtime_target t
   USING(participant_id,privacy_domain_id,runtime_target_id)
  WHERE r.participant_id=pid AND r.privacy_domain_id=privacy AND r.runtime_target_id=target
   AND r.original_work_id=original_work AND r.source_proof->'source'->>'original_work_id'=original_work::text
   AND 'sha256:'||(r.source_proof->'source'->>'capsule_digest')=base_capsule
   AND t.state='ACTIVE_MATCHED' AND t.active_generation_digest=r.capsule_digest
   AND t.desired_generation_digest=r.capsule_digest AND t.xds_version_digest=r.xds_version_digest
   AND t.policy_generation_digest='sha256:'||(r.source_proof->>'policyGenerationDigest'))
$$;
REVOKE ALL ON FUNCTION openpc.runtime_data_refresh_descendant_current(uuid,uuid,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_data_refresh_descendant_current(uuid,uuid,uuid,uuid,text)
 TO openpc_control_worker,openpc_control_reader;

CREATE OR REPLACE FUNCTION openpc.guard_runtime_data_refresh_observation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE target control.runtime_target; original control.configuration_work; previous_generation numeric;
 historical boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-REFRESH-IMMUTABLE'; END IF;
 PERFORM openpc.assert_request_context(true);
 historical:=NEW.source_proof->>'purpose'='NATIVE_EFFECT_SETTLEMENT';
 IF NOT pg_has_role(current_user,'openpc_control_worker','USAGE')
  OR current_setting('transaction_isolation')<>'read committed'
  OR openpc.current_action_intent_id()<>'ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1'
  OR NEW.participant_id IS DISTINCT FROM openpc.current_participant_id()
  OR NEW.privacy_domain_id IS DISTINCT FROM openpc.current_privacy_domain_id()
  OR NEW.source_proof->>'transactionId' IS DISTINCT FROM pg_current_xact_id()::text
  OR (NEW.ptv_index_digest IS NOT NULL AND NOT coalesce(historical,false) AND NOT (NEW.source_proof ? 'ptvExpiredAtMs') AND coalesce(NEW.source_proof->>'ptvValidUntilNs','') !~ '^[1-9][0-9]{0,19}$')
 THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-REFRESH-CONTEXT'; END IF;
 IF NOT coalesce(historical,false) THEN
 IF NEW.source_proof ? 'ptvExpiredAtMs' THEN
 IF NEW.ptv_index_digest IS NULL OR NEW.source_proof ? 'ptvValidUntilNs'
   OR coalesce(NEW.source_proof->>'ptvExpiredAtMs','') !~ '^[1-9][0-9]{0,19}$'
   OR (NEW.source_proof->>'ptvExpiredAtMs')::numeric>extract(epoch from clock_timestamp())*1000
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-EXPIRED-INDEX'; END IF;
 ELSIF NEW.ptv_index_digest IS NOT NULL THEN
 IF (NEW.source_proof->>'ptvValidUntilNs')::numeric<=extract(epoch from clock_timestamp())*1000000000
  OR (NEW.source_proof->>'ptvValidUntilNs')::numeric>NEW.capsule_valid_until_ns
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-SOURCE-LEASE'; END IF;
 ELSIF NEW.source_proof ? 'ptvValidUntilNs' THEN
  RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-SOURCE-LEASE';
 END IF;
 -- Existing reference lock order, shared with policy/module mutation owners.
 PERFORM openpc.lock_runtime_target_current_sources(NEW.runtime_target_id,
  NEW.source_proof->'source',NEW.source_proof,'REFRESH');
 ELSE
  -- Actual worker-verified native custody only. This does not assert current
  -- data, restore a disposition, renew a capsule or authorize serving.
  IF NEW.source_proof ? 'ptvValidUntilNs'
   OR NOT EXISTS(SELECT 1 FROM control.runtime_activation_observation o
    JOIN control.configuration_work w USING(participant_id,privacy_domain_id,configuration_work_id)
    WHERE o.participant_id=NEW.participant_id AND o.privacy_domain_id=NEW.privacy_domain_id
     AND o.runtime_target_id=NEW.runtime_target_id AND o.configuration_work_id=NEW.original_work_id
     AND o.operation_id=w.operation_id AND o.execution_attempt_id=w.execution_attempt_id
     AND o.activation_receipt_digest=w.result_receipt_digest
     AND o.capsule_digest='sha256:'||(NEW.source_proof->'source'->>'capsule_digest')
     AND w.runtime_configuration_input_id::text=NEW.source_proof->'source'->>'runtime_configuration_input_id'
     AND w.runtime_configuration_generation_id::text=NEW.source_proof->'source'->>'runtime_configuration_generation_id'
     AND w.configuration_digest='sha256:'||(NEW.source_proof->'source'->>'configuration_digest')
     AND w.operation_id::text=NEW.source_proof->'source'->>'original_operation_id'
     AND w.execution_attempt_id::text=NEW.source_proof->'source'->>'original_execution_attempt_id')
  THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-ANCESTRY'; END IF;
 END IF;
 SELECT * INTO STRICT original FROM control.configuration_work w
 WHERE w.participant_id=NEW.participant_id AND w.privacy_domain_id=NEW.privacy_domain_id
  AND w.configuration_work_id=NEW.original_work_id AND w.runtime_target_id=NEW.runtime_target_id
  AND w.state='COMPLETED' AND w.work_kind='RUNTIME_ACTIVATION' FOR SHARE NOWAIT;
 SELECT * INTO STRICT target FROM control.runtime_target t
 WHERE t.participant_id=NEW.participant_id AND t.privacy_domain_id=NEW.privacy_domain_id
  AND t.runtime_target_id=NEW.runtime_target_id FOR UPDATE NOWAIT;
 IF target.state<>'ACTIVE_MATCHED' OR target.active_generation_digest IS DISTINCT FROM NEW.predecessor_digest
  OR target.desired_generation_digest IS DISTINCT FROM NEW.predecessor_digest
  OR NEW.source_proof->>'targetId' IS DISTINCT FROM NEW.runtime_target_id::text
  OR NEW.source_proof->>'capsuleDigest' IS DISTINCT FROM substring(NEW.capsule_digest from 8)
  OR NEW.source_proof->>'identityManifestDigest' IS DISTINCT FROM encode(NEW.identity_manifest_digest,'hex')
  OR NEW.source_proof->>'capsuleValidUntilNs' IS DISTINCT FROM NEW.capsule_valid_until_ns::text
  OR NEW.source_proof->>'ptvIndexDigest' IS DISTINCT FROM encode(NEW.ptv_index_digest,'hex')
  OR NEW.source_proof->>'originalReceiptDigest' IS DISTINCT FROM encode(sha256(NEW.activation_receipt),'hex')
  OR NEW.source_proof->>'originalTokenDigest' IS DISTINCT FROM encode(sha256(NEW.activation_token),'hex')
  OR NEW.source_proof->'source'->>'original_work_id' IS DISTINCT FROM NEW.original_work_id::text
  OR 'sha256:'||(NEW.source_proof->>'policyGenerationDigest') IS DISTINCT FROM original.policy_generation_digest
  OR target.policy_generation_digest IS DISTINCT FROM original.policy_generation_digest
  OR (NOT coalesce(historical,false) AND NOT openpc.runtime_target_discovery_current(NEW.participant_id,NEW.privacy_domain_id,NEW.runtime_target_id))
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-PREDECESSOR'; END IF;
 SELECT r.capsule_generation INTO previous_generation FROM control.runtime_data_refresh_observation r
 WHERE r.participant_id=NEW.participant_id AND r.privacy_domain_id=NEW.privacy_domain_id
  AND r.runtime_target_id=NEW.runtime_target_id AND r.capsule_digest=NEW.predecessor_digest
  AND r.original_work_id=NEW.original_work_id;
 IF previous_generation IS NOT NULL AND NEW.capsule_generation<>previous_generation+1
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-GENERATION'; END IF;
 IF previous_generation IS NULL AND NOT EXISTS(SELECT 1 FROM control.runtime_activation_observation o
  WHERE o.participant_id=NEW.participant_id AND o.privacy_domain_id=NEW.privacy_domain_id
   AND o.configuration_work_id=NEW.original_work_id AND o.runtime_target_id=NEW.runtime_target_id
   AND o.capsule_digest=NEW.predecessor_digest)
 THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-ANCESTRY'; END IF;
 RETURN NEW;
EXCEPTION WHEN lock_not_available THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}';
END $$;
REVOKE ALL ON FUNCTION openpc.guard_runtime_data_refresh_observation() FROM PUBLIC;
DROP TRIGGER IF EXISTS runtime_data_refresh_observation_guard ON control.runtime_data_refresh_observation;
CREATE TRIGGER runtime_data_refresh_observation_guard BEFORE INSERT OR UPDATE OR DELETE ON control.runtime_data_refresh_observation
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_data_refresh_observation();
DROP TRIGGER IF EXISTS runtime_data_refresh_observation_truncate ON control.runtime_data_refresh_observation;
CREATE TRIGGER runtime_data_refresh_observation_truncate BEFORE TRUNCATE ON control.runtime_data_refresh_observation
 FOR EACH STATEMENT EXECUTE FUNCTION openpc.guard_runtime_data_refresh_observation();
CREATE OR REPLACE FUNCTION openpc.project_runtime_data_refresh_observation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE control.runtime_target SET desired_generation_digest=NEW.capsule_digest,
  active_generation_digest=NEW.capsule_digest,xds_version_digest=NEW.xds_version_digest,
  observed_at=clock_timestamp(),updated_at=clock_timestamp(),revision=revision+1
 WHERE participant_id=NEW.participant_id AND privacy_domain_id=NEW.privacy_domain_id
  AND runtime_target_id=NEW.runtime_target_id AND state='ACTIVE_MATCHED'
  AND active_generation_digest=NEW.predecessor_digest AND desired_generation_digest=NEW.predecessor_digest;
 IF NOT FOUND THEN RAISE EXCEPTION '${configurationErrorCodes.conflict}-REFRESH-CAS'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION openpc.project_runtime_data_refresh_observation() FROM PUBLIC;
DROP TRIGGER IF EXISTS runtime_data_refresh_observation_projection ON control.runtime_data_refresh_observation;
CREATE TRIGGER runtime_data_refresh_observation_projection AFTER INSERT ON control.runtime_data_refresh_observation
 FOR EACH ROW EXECUTE FUNCTION openpc.project_runtime_data_refresh_observation();
`;
