import { runtimeCapsuleSourceSql } from '../runtime-capsule-source-guards.mjs';
import {
  ciglPublicationTargetPredicate,
  ciglPublicationInstalledPolicyDigest,
} from './publication-target-predicate.ts';
// Identity publishes with an upsert of this same head. Only pin it for the
// final native commit and confirmation, never for ADS or a witness request.
const activationHeadSql = `
CREATE OR REPLACE FUNCTION openpc.lock_runtime_activation_identity(target uuid, work_id uuid, manifest bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id() IS DISTINCT FROM 'ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1'
 THEN RETURN false; END IF;
 PERFORM 1 FROM control.identity_runtime_snapshot_head h
 JOIN control.identity_runtime_snapshot s USING(participant_id,privacy_domain_id,target_runtime_id,snapshot_id)
 JOIN control.configuration_work w ON w.participant_id=h.participant_id AND w.privacy_domain_id=h.privacy_domain_id
  AND w.runtime_target_id=h.target_runtime_id
 WHERE h.participant_id=openpc.current_participant_id() AND h.privacy_domain_id=openpc.current_privacy_domain_id()
  AND h.target_runtime_id=target AND s.manifest_digest=manifest
  AND s.expires_at_ns>extract(epoch from clock_timestamp())*1000000000
  AND w.configuration_work_id=work_id AND w.work_kind='RUNTIME_ACTIVATION'
  AND w.state='LEASED' AND w.lease_until>clock_timestamp() AND w.execution_started_at IS NULL
 FOR SHARE OF h NOWAIT;
 RETURN FOUND;
END $$;
ALTER FUNCTION openpc.lock_runtime_activation_identity(uuid,uuid,bytea) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_runtime_activation_identity(uuid,uuid,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_runtime_activation_identity(uuid,uuid,bytea) TO openpc_control_worker;

`;
export const activationWithdrawalSql = `
-- An acknowledged withdrawal remains a denial across exactly one undelivered
-- confirmation of this effect. A delivery, a different attempt or a later
-- admission invalidates this proof. It never authorizes serving.
CREATE OR REPLACE FUNCTION openpc.runtime_activation_withdrawn(target uuid, work_id uuid, operation uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT EXISTS(SELECT 1 FROM (
    SELECT * FROM control.runtime_target_disposition_admission
    WHERE participant_id=openpc.current_participant_id() AND privacy_domain_id=openpc.current_privacy_domain_id()
     AND runtime_target_id=target ORDER BY revision DESC LIMIT 1
   ) h JOIN control.runtime_target_disposition_admission a USING(participant_id,privacy_domain_id,runtime_target_id)
   JOIN control.runtime_target_disposition_delivery d ON d.participant_id=a.participant_id AND d.privacy_domain_id=a.privacy_domain_id
    AND d.runtime_target_id=a.runtime_target_id AND d.revision=a.revision
   JOIN control.runtime_target_disposition_acknowledgement k ON k.participant_id=d.participant_id
    AND k.privacy_domain_id=d.privacy_domain_id AND k.runtime_target_id=d.runtime_target_id AND k.delivery_digest=d.delivery_digest
   WHERE a.binding->>'action'='Withdraw' AND a.binding->'cause'->>'kind' IN ('Activation','UnsignedWithdrawalRecovery','UndeliveredConfirmationRecovery')
    AND a.binding->'cause'->>'work_id'=work_id::text AND a.binding->'cause'->>'operation_id'=operation::text
    AND a.binding->'cause'->>'execution_attempt_id' IS NULL
    AND k.claims->>'installed_state'='NewUseDenied'
    AND (a.revision=h.revision OR (a.revision=h.revision-1 AND h.binding->>'action'='ConfirmActivation'
      AND h.binding->'target'=a.binding->'target' AND h.binding->'previous_revision'=to_jsonb(a.revision)
      AND 'sha256:'||(h.binding->>'previous_delivery_digest')=d.delivery_digest
      AND NOT EXISTS(SELECT 1 FROM control.runtime_target_disposition_delivery sent
       WHERE sent.participant_id=h.participant_id AND sent.privacy_domain_id=h.privacy_domain_id
        AND sent.runtime_target_id=h.runtime_target_id AND sent.revision=h.revision)
      AND EXISTS(SELECT 1 FROM control.runtime_activation_observation o
       WHERE o.participant_id=h.participant_id AND o.privacy_domain_id=h.privacy_domain_id
        AND o.runtime_target_id=h.runtime_target_id AND o.configuration_work_id=work_id AND o.operation_id=operation
        AND h.binding->'cause'=jsonb_build_object('kind','Activation','work_id',work_id::text,
          'operation_id',operation::text,'execution_attempt_id',o.execution_attempt_id::text)
        AND h.binding->'source'->>'original_work_id'=work_id::text
        AND o.capsule_digest='sha256:'||(h.binding->'source'->>'capsule_digest')
        AND o.capsule_digest='sha256:'||(h.activation_proof->>'capsuleDigest')))))
$$;
REVOKE ALL ON FUNCTION openpc.runtime_activation_withdrawn(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_activation_withdrawn(uuid,uuid,uuid)
 TO openpc_control_worker,openpc_control_runtime,openpc_control_reader;
`;

export const activationIdentitySql = activationHeadSql + activationWithdrawalSql;
export const ciglActivationGuardsSql = `
${activationIdentitySql}
-- Only verified data-only advances may change the target revision between approval and dispatch.
CREATE OR REPLACE FUNCTION openpc.cigl_verified_data_generation(target uuid,capsule text)
RETURNS numeric LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
 SELECT coalesce(
  (SELECT r.capsule_generation FROM control.runtime_data_refresh_observation r
   WHERE r.participant_id=openpc.current_participant_id() AND r.privacy_domain_id=openpc.current_privacy_domain_id()
    AND r.runtime_target_id=target AND r.capsule_digest=capsule AND r.original_work_id=source.original_work_id),
  (SELECT min(r.capsule_generation)-1 FROM control.runtime_data_refresh_observation r
   WHERE r.participant_id=openpc.current_participant_id() AND r.privacy_domain_id=openpc.current_privacy_domain_id()
    AND r.runtime_target_id=target AND r.predecessor_digest=capsule AND r.original_work_id=source.original_work_id))
 FROM openpc.runtime_capsule_activation_source(target,capsule) source
$$;
CREATE OR REPLACE FUNCTION openpc.cigl_activation_revision_matches(target uuid,approved_capsule text,
 approved_revision bigint,current_capsule text,current_revision bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT coalesce(approved_revision>0 AND openpc.cigl_capsules_share_source(target,approved_capsule,current_capsule)
  AND ((approved_capsule=current_capsule AND approved_revision=current_revision)
   OR (approved_capsule<>current_capsule AND current_revision>approved_revision
    AND current_revision::numeric-approved_revision::numeric=
      openpc.cigl_verified_data_generation(target,current_capsule)-openpc.cigl_verified_data_generation(target,approved_capsule))),false)
$$;
REVOKE ALL ON FUNCTION openpc.cigl_verified_data_generation(uuid,text),
 openpc.cigl_activation_revision_matches(uuid,text,bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.cigl_verified_data_generation(uuid,text),
 openpc.cigl_activation_revision_matches(uuid,text,bigint,text,bigint)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;

${runtimeCapsuleSourceSql}
INSERT INTO control.action_intent(action_intent_id,resource_type,operation_class,risk_class,
 maker_checker_required,step_up_required,idempotency_required,existence_disclosure,payload_disclosure,evidence_class)
VALUES('ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1','runtime-targets','UPDATE','HIGH',true,true,true,'AUTHORIZED_ONLY','REDACTED','CIGL_PROFILE_ACTIVATION')
ON CONFLICT DO NOTHING;
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.action_intent WHERE action_intent_id='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
  AND resource_type='runtime-targets' AND operation_class='UPDATE' AND risk_class='HIGH'
  AND maker_checker_required AND step_up_required AND idempotency_required
  AND existence_disclosure='AUTHORIZED_ONLY' AND payload_disclosure='REDACTED' AND evidence_class='CIGL_PROFILE_ACTIVATION')
 THEN RAISE EXCEPTION 'PC-AUTH-0002-CIGL-ACTIVATION-ACTION'; END IF;
END $$;

-- Compilation permanently names its original analysis capsule. A subsequent
-- publication may use the actual approved/observed installation of that exact
-- compiled profile without rewriting the analysis or its signed receipt.
CREATE OR REPLACE FUNCTION openpc.cigl_profile_has_installed_lineage(
 p_profile uuid,p_revision bigint,p_target uuid,p_capsule text,p_policy text)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
 SELECT EXISTS(
  SELECT 1 FROM control.cigl_profile_version version
  JOIN control.cigl_analysis analysis ON analysis.analysis_id=version.analysis_id
   AND analysis.participant_id=version.participant_id AND analysis.privacy_domain_id=version.privacy_domain_id
  JOIN control.runtime_target target ON target.runtime_target_id=analysis.runtime_target_id
   AND target.participant_id=analysis.participant_id AND target.privacy_domain_id=analysis.privacy_domain_id
  WHERE version.profile_id=p_profile AND version.revision=p_revision AND version.state='COMPILED'
   AND version.participant_id=openpc.current_participant_id() AND version.privacy_domain_id=openpc.current_privacy_domain_id()
   AND analysis.state='REVIEWED' AND analysis.revision=3 AND analysis.runtime_target_id=p_target
   AND target.active_generation_digest=p_capsule
   AND ((analysis.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(p_target,p_capsule)) AND analysis.policy_generation_digest=p_policy) OR EXISTS(
    SELECT 1 FROM control.runtime_activation_observation observation
    JOIN control.runtime_configuration_generation generation
     ON generation.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
      AND generation.participant_id=observation.participant_id AND generation.privacy_domain_id=observation.privacy_domain_id
    JOIN control.configuration_work work ON work.configuration_work_id=observation.configuration_work_id
     AND work.participant_id=observation.participant_id AND work.privacy_domain_id=observation.privacy_domain_id
     AND work.operation_id=observation.operation_id AND work.execution_attempt_id=observation.execution_attempt_id
     AND work.runtime_configuration_generation_id=generation.runtime_configuration_generation_id
     AND work.runtime_target_id=observation.runtime_target_id AND work.xds_version_digest=observation.xds_version_digest
     AND work.generation_digest=generation.generation_digest
    WHERE observation.participant_id=version.participant_id AND observation.privacy_domain_id=version.privacy_domain_id
     AND observation.runtime_target_id=p_target AND observation.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(p_target,p_capsule))
     AND generation.runtime_target_id=p_target AND generation.policy_generation_digest=p_policy AND generation.state='ACTIVE'
     AND work.work_kind='RUNTIME_ACTIVATION' AND work.state='COMPLETED' AND work.execution_started_at IS NOT NULL
     AND work.result_receipt_digest=observation.activation_receipt_digest
     AND generation.cigl_profile_selection->'profiles' @> jsonb_build_array(jsonb_build_object(
      'profileId','urn:openpc:resource:'||version.profile_id::text,'profileRevision',version.revision::text,
      'profileDigest',version.profile_digest,'compilationArtifactDigest',version.artifact_digest)))))
$$;
REVOKE ALL ON FUNCTION openpc.cigl_profile_has_installed_lineage(uuid,bigint,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.cigl_profile_has_installed_lineage(uuid,bigint,uuid,text,text)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;

-- A different input is admissible only for this exact approved transition.
-- Native consumers additionally authenticate and compare both complete CBOR inputs.
CREATE OR REPLACE FUNCTION openpc.cigl_configuration_transition_current(
 p_generation control.runtime_configuration_generation,p_configuration text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
DECLARE transition jsonb:=p_generation.cigl_profile_selection->'configurationTransition';
 bounds jsonb:=transition->'readBlockAuthority'; bound_entry record;
 add_write_route boolean:=p_generation.cigl_profile_selection ? 'policyRenewal';
 write_budget_provider text:=transition->>'writeBudgetProviderId';
BEGIN
 IF NOT openpc.matches_participant(p_generation.participant_id)
  OR NOT openpc.matches_privacy(p_generation.privacy_domain_id)
  OR jsonb_typeof(transition) IS DISTINCT FROM 'object'
  OR NOT transition ?& ARRAY['expectedConfigurationDigest','configurationInputId','configurationDigest']
  OR transition-ARRAY['expectedConfigurationDigest','configurationInputId','configurationDigest','readBlockAuthority','writeBudgetProviderId']<>'{}'::jsonb
  OR (transition ? 'writeBudgetProviderId' AND (add_write_route OR
    (write_budget_provider ~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') IS DISTINCT FROM true
    OR write_budget_provider IS DISTINCT FROM p_generation.provider_profile_id::text))
  OR EXISTS(SELECT 1 FROM jsonb_each(transition-'readBlockAuthority') field WHERE jsonb_typeof(field.value)<>'string')
  OR (transition->>'expectedConfigurationDigest' ~ '^sha256:[0-9a-f]{64}$') IS DISTINCT FROM true
  OR (transition->>'configurationDigest' ~ '^sha256:[0-9a-f]{64}$') IS DISTINCT FROM true
  OR (transition->>'configurationInputId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') IS DISTINCT FROM true
  OR transition->>'expectedConfigurationDigest'=transition->>'configurationDigest'
  OR p_configuration IS DISTINCT FROM transition->>'configurationDigest'
 THEN RETURN false; END IF;
 IF transition ? 'readBlockAuthority' THEN
  IF jsonb_typeof(bounds) IS DISTINCT FROM 'object'
   OR EXISTS(SELECT 1 FROM jsonb_each(bounds) value WHERE jsonb_typeof(value.value)<>'string')
  THEN RETURN false; END IF;
  IF bounds->>'mode'='CANONICAL_RANGE' THEN
   IF NOT bounds ?& ARRAY['mode','minimum_block','maximum_block']
    OR bounds-ARRAY['mode','minimum_block','maximum_block']<>'{}'::jsonb
   THEN RETURN false; END IF;
  ELSIF bounds->>'mode'='PINNED' THEN
   IF NOT bounds ?& ARRAY['mode','block_number','block_hash','state_root']
    OR bounds-ARRAY['mode','block_number','block_hash','state_root']<>'{}'::jsonb
    OR (bounds->>'block_hash' ~ '^[0-9a-f]{64}$') IS DISTINCT FROM true
    OR (bounds->>'state_root' ~ '^[0-9a-f]{64}$') IS DISTINCT FROM true
   THEN RETURN false; END IF;
  ELSE RETURN false; END IF;
  FOR bound_entry IN SELECT key,value FROM jsonb_each_text(bounds)
   WHERE key IN ('block_number','minimum_block','maximum_block') LOOP
   IF bound_entry.value !~ '^(0|[1-9][0-9]{0,19})$' THEN RETURN false; END IF;
   IF bound_entry.value::numeric>18446744073709551615 THEN RETURN false; END IF;
  END LOOP;
  IF bounds->>'mode'='CANONICAL_RANGE'
   AND (bounds->>'minimum_block')::numeric>(bounds->>'maximum_block')::numeric
  THEN RETURN false; END IF;
 END IF;
 RETURN 1=(SELECT count(*) FROM control.runtime_activation_observation observation
  JOIN control.runtime_configuration_generation previous
   ON previous.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
    AND previous.participant_id=observation.participant_id AND previous.privacy_domain_id=observation.privacy_domain_id
    AND previous.runtime_target_id=observation.runtime_target_id AND previous.generation_digest=observation.generation_digest
    AND previous.state='ACTIVE' AND (add_write_route OR previous.policy_generation_digest=p_generation.policy_generation_digest)
    AND (add_write_route OR (previous.provider_profile_id=p_generation.provider_profile_id)<>(write_budget_provider IS NOT NULL))
    AND previous.projection_plan_id IS NOT DISTINCT FROM p_generation.projection_plan_id
    AND previous.cigl_profile_selection->'profiles'=p_generation.cigl_profile_selection->'profiles'
  JOIN control.configuration_work work ON work.configuration_work_id=observation.configuration_work_id
   AND work.participant_id=observation.participant_id AND work.privacy_domain_id=observation.privacy_domain_id
   AND work.operation_id=observation.operation_id AND work.execution_attempt_id=observation.execution_attempt_id
   AND work.runtime_configuration_generation_id=previous.runtime_configuration_generation_id
   AND work.runtime_target_id=observation.runtime_target_id AND work.generation_digest=previous.generation_digest
   AND work.result_receipt_digest=observation.activation_receipt_digest AND work.execution_started_at IS NOT NULL
   AND work.work_kind='RUNTIME_ACTIVATION' AND work.state='COMPLETED'
   AND work.configuration_digest=transition->>'expectedConfigurationDigest'
  JOIN control.runtime_configuration_input previous_input
   ON previous_input.participant_id=work.participant_id AND previous_input.privacy_domain_id=work.privacy_domain_id
    AND 'sha256:'||encode(previous_input.configuration_digest,'hex')=work.configuration_digest
  JOIN control.runtime_configuration_input_current_metadata successor
   ON successor.participant_id=work.participant_id AND successor.privacy_domain_id=work.privacy_domain_id
    AND successor.module_installation_id=previous_input.module_installation_id
    AND successor.runtime_configuration_input_id::text=transition->>'configurationInputId'
    AND 'sha256:'||encode(successor.configuration_digest,'hex')=p_configuration
    AND EXISTS(SELECT 1 FROM jsonb_array_elements(successor.resource_bindings) b
      WHERE b->>'kind'='ProviderProfile' AND b->>'id'=p_generation.provider_profile_id::text
        AND coalesce(b->>'idempotencyClass','GovernedWrite')='GovernedWrite')
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(successor.resource_bindings) b
      WHERE b->>'kind'='ProviderProfile' AND NOT EXISTS(SELECT 1 FROM
        openpc.current_provider_evidence((b->>'id')::uuid,b->>'digest',p_configuration)))
  JOIN control.provider_profile provider ON provider.provider_profile_id=p_generation.provider_profile_id
   AND provider.participant_id=work.participant_id AND provider.privacy_domain_id=work.privacy_domain_id
   AND provider.state IN ('QUALIFIED','ACTIVE')
  JOIN control.provider_probe_observation probe ON probe.observation_id=provider.qualification_observation_id
   AND probe.provider_profile_id=provider.provider_profile_id AND probe.participant_id=provider.participant_id
   AND probe.privacy_domain_id=provider.privacy_domain_id AND probe.state='OBSERVED'
   AND probe.input_digest=provider.behavior_fingerprint AND probe.configuration_digest=p_configuration
   AND provider.revision=probe.observed_revision+2 AND probe.valid_until>clock_timestamp()
   AND probe.observation->'read_block_authority' IS NOT DISTINCT FROM bounds
   AND probe.observation->'connection'->>'endpoint_content_digest' IS NOT NULL
   AND probe.observation->'connection'->>'configuration_digest' IS NOT NULL
   AND EXISTS(SELECT 1 FROM control.configuration_work qualification
    WHERE qualification.resource_id=provider.provider_profile_id AND qualification.participant_id=provider.participant_id
     AND qualification.privacy_domain_id=provider.privacy_domain_id AND qualification.work_kind='PROVIDER_QUALIFICATION'
     AND qualification.state='COMPLETED' AND qualification.result_receipt->>'artifactDigest'=provider.behavior_fingerprint
     AND qualification.result_receipt->>'liveObservationId'=probe.observation_id::text
     AND qualification.result_receipt->>'liveObservationDigest'=probe.observation_digest
     AND qualification.result_receipt->'liveObservation'=probe.observation)
   AND EXISTS(SELECT 1 FROM control.provider_probe_observation historical_probe
    WHERE historical_probe.provider_profile_id=previous.provider_profile_id
     AND historical_probe.participant_id=provider.participant_id AND historical_probe.privacy_domain_id=provider.privacy_domain_id
     AND historical_probe.state='OBSERVED' AND historical_probe.configuration_digest=work.configuration_digest
     AND previous_input.resource_bindings @> jsonb_build_array(jsonb_build_object('kind','ProviderProfile',
       'id',previous.provider_profile_id::text,'digest',historical_probe.input_digest,'chainId',provider.chain_id))
     AND historical_probe.observation->'connection'->'endpoint_id'=probe.observation->'connection'->'endpoint_id'
     AND historical_probe.observation->'connection'->'endpoint_content_digest'=probe.observation->'connection'->'endpoint_content_digest'
     AND CASE WHEN add_write_route OR write_budget_provider IS NOT NULL THEN
       historical_probe.observation->'read_block_authority' IS NOT DISTINCT FROM probe.observation->'read_block_authority'
     ELSE historical_probe.observation->'connection'->'provider_id'=probe.observation->'connection'->'provider_id'
       AND historical_probe.observation->'connection'->'configuration_digest'=probe.observation->'connection'->'configuration_digest' END)
  WHERE observation.runtime_target_id=p_generation.runtime_target_id
   AND observation.participant_id=p_generation.participant_id AND observation.privacy_domain_id=p_generation.privacy_domain_id
   AND observation.capsule_digest=(select base_capsule_digest from
     openpc.runtime_capsule_activation_source(p_generation.runtime_target_id,p_generation.predecessor_digest))
   AND successor.resource_bindings @> jsonb_build_array(jsonb_build_object('kind','ProviderProfile',
     'id',provider.provider_profile_id::text,'digest',provider.behavior_fingerprint,'chainId',provider.chain_id)));
END $$;
REVOKE ALL ON FUNCTION openpc.cigl_configuration_transition_current(control.runtime_configuration_generation,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.cigl_configuration_transition_current(control.runtime_configuration_generation,text)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;

CREATE OR REPLACE FUNCTION openpc.guard_cigl_activation_selection()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
DECLARE item jsonb; last_id text:=''; selected control.cigl_profile_version; root_id uuid; roots uuid[]:='{}';
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.cigl_profile_selection IS DISTINCT FROM OLD.cigl_profile_selection THEN
   RAISE EXCEPTION 'PC-DATA-6004-CIGL-ACTIVATION-IMMUTABLE'; END IF;
  IF OLD.cigl_profile_selection IS NOT NULL AND
   ROW(NEW.runtime_configuration_generation_id,NEW.participant_id,NEW.privacy_domain_id,NEW.runtime_target_id,
     NEW.provider_profile_id,NEW.projection_plan_id,NEW.predecessor_digest,NEW.generation_digest,NEW.policy_generation_digest,NEW.created_at)
   IS DISTINCT FROM ROW(OLD.runtime_configuration_generation_id,OLD.participant_id,OLD.privacy_domain_id,OLD.runtime_target_id,
     OLD.provider_profile_id,OLD.projection_plan_id,OLD.predecessor_digest,OLD.generation_digest,OLD.policy_generation_digest,OLD.created_at) THEN
   RAISE EXCEPTION 'PC-DATA-6004-CIGL-ACTIVATION-IMMUTABLE'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.cigl_profile_selection IS NULL THEN
  IF EXISTS(SELECT 1 FROM control.runtime_target target
   JOIN control.runtime_activation_observation observation ON observation.runtime_target_id=target.runtime_target_id
    AND observation.participant_id=target.participant_id AND observation.privacy_domain_id=target.privacy_domain_id
    AND observation.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(target.runtime_target_id,target.active_generation_digest))
   JOIN control.runtime_configuration_generation previous ON previous.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
   WHERE target.runtime_target_id=NEW.runtime_target_id AND previous.cigl_profile_selection IS NOT NULL) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-CIGL-ACTIVATION-REQUIRED'; END IF;
  RETURN NEW;
 END IF;
 PERFORM openpc.assert_request_context(true);
 PERFORM openpc.lock_cigl_grant_sources();
 IF openpc.current_action_intent_id()<>'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
  OR NEW.participant_id<>openpc.current_participant_id() OR NEW.privacy_domain_id<>openpc.current_privacy_domain_id()
  OR NEW.state<>'ACTIVATING' OR NEW.revision<>1 OR NEW.predecessor_digest IS NULL
  OR NOT EXISTS(SELECT 1 FROM control.participant WHERE participant_id=NEW.participant_id AND state='ACTIVE'
    AND archived_at IS NULL AND authority_epoch::text=NEW.cigl_profile_selection->>'participantEpoch')
  OR NOT EXISTS(SELECT 1 FROM control.runtime_target target WHERE target.runtime_target_id=NEW.runtime_target_id
    AND target.participant_id=NEW.participant_id AND target.privacy_domain_id=NEW.privacy_domain_id
    AND target.active_generation_digest=NEW.predecessor_digest
    AND ${ciglPublicationTargetPredicate('target')}) THEN
  RAISE EXCEPTION 'PC-AUTH-0002-CIGL-ACTIVATION-SOURCE'; END IF;
 IF NEW.cigl_profile_selection ? 'policyRenewal' THEN
  IF NOT EXISTS(SELECT 1 FROM control.policy_activation_occurrence occurrence
   JOIN control.policy_activation activation ON activation.policy_activation_id=occurrence.activation_occurrence_id
    AND activation.participant_id=occurrence.participant_id AND activation.privacy_domain_id=occurrence.privacy_domain_id
    AND activation.policy_generation_id=occurrence.policy_generation_id AND activation.state='PREPARED'
   JOIN control.policy_generation policy ON policy.policy_generation_id=occurrence.policy_generation_id
    AND policy.participant_id=occurrence.participant_id AND policy.privacy_domain_id=occurrence.privacy_domain_id
    AND policy.state='PREPARED' AND NOT policy.active
   JOIN control.policy_activation_occurrence_target cohort ON cohort.activation_occurrence_id=occurrence.activation_occurrence_id
    AND cohort.participant_id=occurrence.participant_id AND cohort.privacy_domain_id=occurrence.privacy_domain_id
   WHERE occurrence.participant_id=NEW.participant_id AND occurrence.privacy_domain_id=NEW.privacy_domain_id
    AND 'urn:openpc:resource:'||occurrence.activation_occurrence_id::text=NEW.cigl_profile_selection->'policyRenewal'->>'activationOccurrenceRef'
    AND occurrence.revision::text=NEW.cigl_profile_selection->'policyRenewal'->>'expectedRevision'
    AND occurrence.state='REQUESTED' AND occurrence.total_target_count=1
    AND 'sha256:'||encode(policy.generation_digest,'hex')=NEW.policy_generation_digest
    AND NEW.policy_generation_digest=NEW.cigl_profile_selection->'policyRenewal'->>'policyGenerationDigest'
    AND cohort.runtime_target_id=NEW.runtime_target_id AND cohort.phase='FORWARD' AND cohort.state='REQUESTED'
    AND (cohort.expected_predecessor_digest=NEW.predecessor_digest or exists(select 1 from openpc.runtime_capsule_activation_source(cohort.runtime_target_id,cohort.expected_predecessor_digest) reviewed
       join openpc.runtime_capsule_activation_source(cohort.runtime_target_id,NEW.predecessor_digest) actual
        using(original_work_id,base_capsule_digest))) AND cohort.configuration_work_id IS NULL) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-CIGL-RENEWAL-AUTHORITY'; END IF;
  -- Carry exact installed graphs. The owner permits one omitted read graph only
  -- for an exact method removal, which it checks against both canonical policies.
  IF NOT EXISTS(SELECT 1 FROM control.runtime_activation_observation observation
   JOIN control.runtime_configuration_generation previous ON previous.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
    AND previous.participant_id=observation.participant_id AND previous.privacy_domain_id=observation.privacy_domain_id
   WHERE observation.runtime_target_id=NEW.runtime_target_id AND observation.participant_id=NEW.participant_id
    AND observation.privacy_domain_id=NEW.privacy_domain_id AND observation.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(NEW.runtime_target_id,NEW.predecessor_digest))
    AND previous.state='ACTIVE' AND previous.cigl_profile_selection IS NOT NULL
    AND ((SELECT jsonb_agg(value-'grantSourcesDigest' ORDER BY value->>'profileId') FROM jsonb_array_elements(previous.cigl_profile_selection->'profiles'))
      = (SELECT jsonb_agg(value-'grantSourcesDigest' ORDER BY value->>'profileId') FROM jsonb_array_elements(NEW.cigl_profile_selection->'profiles'))
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(previous.cigl_profile_selection->'profiles') omitted
      JOIN control.cigl_method_profile profile ON 'urn:openpc:resource:'||profile.profile_id::text=omitted.value->>'profileId'
       AND profile.participant_id=previous.participant_id AND profile.privacy_domain_id=previous.privacy_domain_id
      JOIN control.contract_method_policy method ON method.contract_method_policy_id=profile.root_contract_method_policy_id
       AND method.participant_id=profile.participant_id AND method.privacy_domain_id=profile.privacy_domain_id
       AND method.effect='READ'
      WHERE previous.policy_generation_digest<>NEW.policy_generation_digest
       AND (SELECT jsonb_agg(value-'grantSourcesDigest' ORDER BY value->>'profileId')
            FROM jsonb_array_elements(previous.cigl_profile_selection->'profiles')
            WHERE value->>'profileId'<>omitted.value->>'profileId')
        = (SELECT jsonb_agg(value-'grantSourcesDigest' ORDER BY value->>'profileId')
           FROM jsonb_array_elements(NEW.cigl_profile_selection->'profiles'))))) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-CIGL-RENEWAL-LINEAGE'; END IF;
 ELSE
  IF NOT EXISTS(SELECT 1 FROM control.runtime_target installed_target WHERE installed_target.runtime_target_id=NEW.runtime_target_id
   AND installed_target.participant_id=NEW.participant_id AND installed_target.privacy_domain_id=NEW.privacy_domain_id
   AND installed_target.active_generation_digest=NEW.predecessor_digest
   AND ${ciglPublicationInstalledPolicyDigest('installed_target')}=NEW.policy_generation_digest) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-CIGL-RENEWAL-REQUIRED'; END IF;
 END IF;
 IF NEW.cigl_profile_selection ? 'configurationTransition' AND
  openpc.cigl_configuration_transition_current(NEW,NEW.cigl_profile_selection->'configurationTransition'->>'configurationDigest') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'PC-AUTH-0002-CIGL-CONFIGURATION-TRANSITION'; END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(NEW.cigl_profile_selection->'profiles') LOOP
  IF jsonb_typeof(item) IS DISTINCT FROM 'object' OR NOT item ?& ARRAY['profileId','profileRevision','profileDigest','compilationArtifactDigest','grantSourcesDigest']
   OR item-ARRAY['profileId','profileRevision','profileDigest','compilationArtifactDigest','grantSourcesDigest']<>'{}'::jsonb
   OR EXISTS(SELECT 1 FROM jsonb_each(item) field WHERE jsonb_typeof(field.value)<>'string')
   OR (item->>'profileId' ~ '^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') IS DISTINCT FROM true
   OR (item->>'profileRevision' ~ '^[1-9][0-9]{0,19}$') IS DISTINCT FROM true
   OR (item->>'grantSourcesDigest' ~ '^sha256:[0-9a-f]{64}$') IS DISTINCT FROM true
   OR item->>'profileId'<=last_id THEN RAISE EXCEPTION 'PC-DATA-6004-CIGL-ACTIVATION-SELECTION'; END IF;
  last_id:=item->>'profileId';
  SELECT version.* INTO selected FROM control.cigl_profile_version version
   JOIN control.cigl_analysis analysis ON analysis.analysis_id=version.analysis_id
    AND analysis.participant_id=version.participant_id AND analysis.privacy_domain_id=version.privacy_domain_id
   WHERE version.profile_id=substring(item->>'profileId' from 21)::uuid AND version.revision::text=item->>'profileRevision'
    AND version.participant_id=NEW.participant_id AND version.privacy_domain_id=NEW.privacy_domain_id
    AND version.state='COMPILED' AND version.profile_digest=item->>'profileDigest' AND version.artifact_digest=item->>'compilationArtifactDigest'
    AND version.dependency_paths_digest IS NOT NULL AND analysis.runtime_target_id=NEW.runtime_target_id
    AND openpc.cigl_profile_has_installed_lineage(version.profile_id,version.revision,
      NEW.runtime_target_id,NEW.predecessor_digest,
      (SELECT ${ciglPublicationInstalledPolicyDigest('installed_target')}
       FROM control.runtime_target installed_target WHERE installed_target.runtime_target_id=NEW.runtime_target_id
        AND installed_target.participant_id=NEW.participant_id AND installed_target.privacy_domain_id=NEW.privacy_domain_id));
  IF NOT FOUND THEN RAISE EXCEPTION 'PC-DATA-6007-CIGL-ACTIVATION-SELECTION'; END IF;
  SELECT root_contract_method_policy_id INTO root_id FROM control.cigl_method_profile WHERE profile_id=selected.profile_id;
  IF root_id=ANY(roots) THEN RAISE EXCEPTION 'PC-DATA-6004-CIGL-ACTIVATION-ROOT'; END IF;
  roots:=array_append(roots,root_id);
 END LOOP;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS cigl_activation_selection_guard ON control.runtime_configuration_generation;
CREATE TRIGGER cigl_activation_selection_guard BEFORE INSERT OR UPDATE ON control.runtime_configuration_generation
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_cigl_activation_selection();

CREATE OR REPLACE FUNCTION openpc.guard_cigl_activation_work()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM control.runtime_configuration_generation generation
   WHERE generation.runtime_configuration_generation_id=OLD.runtime_configuration_generation_id
    AND generation.cigl_profile_selection IS NOT NULL) AND
  ROW(NEW.configuration_work_id,NEW.participant_id,NEW.privacy_domain_id,NEW.operation_id,NEW.work_kind,NEW.resource_id,
    NEW.input_digest,NEW.configuration_digest,NEW.runtime_configuration_generation_id,NEW.runtime_target_id,
    NEW.generation_digest,NEW.predecessor_digest,NEW.policy_generation_digest,NEW.xds_version_digest,NEW.created_at)
  IS DISTINCT FROM ROW(OLD.configuration_work_id,OLD.participant_id,OLD.privacy_domain_id,OLD.operation_id,OLD.work_kind,OLD.resource_id,
    OLD.input_digest,OLD.configuration_digest,OLD.runtime_configuration_generation_id,OLD.runtime_target_id,
    OLD.generation_digest,OLD.predecessor_digest,OLD.policy_generation_digest,OLD.xds_version_digest,OLD.created_at) THEN
  RAISE EXCEPTION 'PC-DATA-6004-CIGL-ACTIVATION-WORK-IMMUTABLE'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS cigl_activation_work_guard ON control.configuration_work;
CREATE TRIGGER cigl_activation_work_guard BEFORE UPDATE ON control.configuration_work
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_cigl_activation_work();

CREATE OR REPLACE FUNCTION openpc.require_cigl_activation_selection()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NEW.cigl_profile_selection IS NULL THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.configuration_work work
  JOIN control.mutation_evidence evidence ON evidence.operation_id=work.operation_id
   AND evidence.participant_id=work.participant_id AND evidence.privacy_domain_id=work.privacy_domain_id
  JOIN control.mutation_candidate candidate ON candidate.consumed_operation_id=evidence.operation_id
   AND candidate.participant_id=evidence.participant_id AND candidate.privacy_domain_id=evidence.privacy_domain_id
   AND candidate.catalog_operation_id=evidence.catalog_operation_id AND candidate.candidate_digest=evidence.candidate_digest
  JOIN control.runtime_target target ON target.runtime_target_id=NEW.runtime_target_id
   AND target.participant_id=NEW.participant_id AND target.privacy_domain_id=NEW.privacy_domain_id
  WHERE work.runtime_configuration_generation_id=NEW.runtime_configuration_generation_id
   AND work.participant_id=NEW.participant_id AND work.privacy_domain_id=NEW.privacy_domain_id
   AND work.work_kind='RUNTIME_ACTIVATION' AND work.runtime_target_id=NEW.runtime_target_id AND work.resource_id=NEW.runtime_target_id
   AND work.generation_digest=NEW.generation_digest AND work.predecessor_digest=NEW.predecessor_digest
   AND (not (NEW.cigl_profile_selection ? 'configurationTransition')
     OR (work.configuration_digest=NEW.cigl_profile_selection->'configurationTransition'->>'configurationDigest'
       AND (TG_OP<>'INSERT' OR openpc.cigl_configuration_transition_current(NEW,work.configuration_digest))))
   AND work.policy_generation_digest=NEW.policy_generation_digest AND work.input_digest='sha256:'||encode(candidate.candidate_digest,'hex')
   AND evidence.catalog_operation_id='CFG-OP-ACTIVATE-CIGL-PROFILES' AND evidence.action_intent_id='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
   AND evidence.aggregate_type='runtime-targets' AND evidence.aggregate_id=NEW.runtime_target_id
   AND candidate.resource_id=NEW.runtime_target_id AND candidate.state='CONSUMED'
   AND openpc.cigl_activation_revision_matches(NEW.runtime_target_id,candidate.candidate_document->>'expectedGenerationDigest',
     candidate.expected_revision,NEW.predecessor_digest,evidence.aggregate_version-1)
   AND candidate.candidate_document->>'targetRef'='urn:openpc:resource:'||NEW.runtime_target_id::text
   AND (jsonb_build_object('participantEpoch',candidate.candidate_document->'participantEpoch','profiles',candidate.candidate_document->'profiles') || CASE WHEN candidate.candidate_document ? 'policyRenewal' THEN jsonb_build_object('policyRenewal',candidate.candidate_document->'policyRenewal') ELSE '{}'::jsonb END || CASE WHEN candidate.candidate_document ? 'configurationTransition' THEN jsonb_build_object('configurationTransition',candidate.candidate_document->'configurationTransition') ELSE '{}'::jsonb END)=NEW.cigl_profile_selection
   AND NEW.generation_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(jsonb_build_object(
      'purpose','openpc.runtime.cigl-profile-selection.v1','baseCapsuleDigest',candidate.candidate_document->>'expectedGenerationDigest',
      'selection',NEW.cigl_profile_selection)),'UTF8')),'hex')
   AND (TG_OP<>'INSERT' OR (target.state='STAGING' AND target.revision=evidence.aggregate_version AND target.desired_generation_digest=NEW.generation_digest))
   AND EXISTS(SELECT 1 FROM control.outbox_event event WHERE event.participant_id=NEW.participant_id AND event.privacy_domain_id=NEW.privacy_domain_id
    AND event.aggregate_id=NEW.runtime_target_id AND event.aggregate_type='runtime-targets'
    AND event.event_type='openpc.cigl.profile.activation-requested.v1'
    AND event.payload_digest=sha256(event.payload_cbor)
    AND convert_from(event.payload_cbor,'UTF8')::jsonb->>'candidateDigest'='sha256:'||encode(candidate.candidate_digest,'hex')
    AND convert_from(event.payload_cbor,'UTF8')::jsonb->>'revision'=evidence.aggregate_version::text
    AND convert_from(event.payload_cbor,'UTF8')::jsonb->>'authorizationEvidenceDigest'='sha256:'||encode(evidence.evidence_digest,'hex'))) THEN
  RAISE EXCEPTION 'PC-AUTH-0002-CIGL-ACTIVATION-PROVENANCE'; END IF;
 IF NEW.cigl_profile_selection ? 'policyRenewal' AND NOT EXISTS(
  SELECT 1 FROM control.policy_activation_occurrence occurrence
  JOIN control.policy_activation_occurrence_target cohort ON cohort.activation_occurrence_id=occurrence.activation_occurrence_id
   AND cohort.participant_id=occurrence.participant_id AND cohort.privacy_domain_id=occurrence.privacy_domain_id
  JOIN control.configuration_work work ON work.configuration_work_id=cohort.configuration_work_id
   AND work.participant_id=cohort.participant_id AND work.privacy_domain_id=cohort.privacy_domain_id
  WHERE occurrence.participant_id=NEW.participant_id AND occurrence.privacy_domain_id=NEW.privacy_domain_id
   AND 'urn:openpc:resource:'||occurrence.activation_occurrence_id::text=NEW.cigl_profile_selection->'policyRenewal'->>'activationOccurrenceRef'
   AND cohort.runtime_target_id=NEW.runtime_target_id AND cohort.phase='FORWARD'
   AND cohort.runtime_configuration_generation_id=NEW.runtime_configuration_generation_id
   AND work.runtime_configuration_generation_id=NEW.runtime_configuration_generation_id
   AND work.policy_generation_digest=NEW.policy_generation_digest
   AND occurrence.target_generation_digest=decode(substring(NEW.policy_generation_digest from 8),'hex')) THEN
  RAISE EXCEPTION 'PC-AUTH-0002-CIGL-RENEWAL-PROVENANCE'; END IF;
 IF NEW.state='ACTIVE' AND NOT EXISTS(SELECT 1 FROM control.runtime_activation_observation observation
  JOIN control.configuration_work work ON work.configuration_work_id=observation.configuration_work_id
  JOIN control.runtime_target target ON target.runtime_target_id=NEW.runtime_target_id
  WHERE observation.runtime_configuration_generation_id=NEW.runtime_configuration_generation_id
   AND observation.generation_digest=NEW.generation_digest AND observation.capsule_digest=target.active_generation_digest
   AND target.active_generation_digest=target.desired_generation_digest AND work.state='COMPLETED'
   AND (target.state='ACTIVE_MATCHED' OR (target.state='FAILED' AND work.last_error_code='PC-RUNTIME-3002'
    AND work.result_receipt_digest=observation.activation_receipt_digest AND work.operation_id=observation.operation_id
    AND work.execution_attempt_id=observation.execution_attempt_id AND work.runtime_target_id=target.runtime_target_id
    AND openpc.runtime_activation_withdrawn(target.runtime_target_id,work.configuration_work_id,work.operation_id)))) THEN
  RAISE EXCEPTION 'PC-AUTH-0002-CIGL-ACTIVATION-EFFECT'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS cigl_activation_selection_provenance ON control.runtime_configuration_generation;
CREATE CONSTRAINT TRIGGER cigl_activation_selection_provenance AFTER INSERT OR UPDATE ON control.runtime_configuration_generation
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_cigl_activation_selection();
`;
