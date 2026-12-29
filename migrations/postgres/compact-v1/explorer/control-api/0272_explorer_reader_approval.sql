-- OPENPC CONTROL-API SECURITY TAIL

SET ROLE openpc_control_owner;

-- The reviewed profile is scoped by the caller's existing transaction context.
-- It approves a caller and mapping only. Module and user checks remain separate.
DROP POLICY IF EXISTS explorer_reader_lookup ON control.privacy_explorer_profile;
CREATE POLICY explorer_reader_lookup ON control.privacy_explorer_profile FOR SELECT TO openpc_control_owner
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
        AND profile->>'kind'='OPENOS_READER_V1');

CREATE OR REPLACE FUNCTION openpc.explorer_reader_deadline(
 p_environment text,p_digest text,p_target uuid,p_chain text,p_client text,p_callback text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog AS $$
DECLARE deadline bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id() IS DISTINCT FROM 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'
    OR current_setting('transaction_isolation')<>'read committed' THEN RETURN NULL; END IF;
 SELECT CASE WHEN count(*)=1 THEN floor(extract(epoch FROM min((profile->>'maximumDeadlineAt')::timestamptz))*1000)::bigint END
 INTO deadline FROM control.privacy_explorer_profile
 WHERE participant_id=openpc.current_participant_id() AND privacy_domain_id=openpc.current_privacy_domain_id()
   AND state='REGISTERED' AND revocation_operation_id IS NULL
   AND profile->>'kind'='OPENOS_READER_V1'
   AND profile->>'participantId'=participant_id::text AND profile->>'privacyDomainId'=privacy_domain_id::text
   AND profile->>'environment'=p_environment AND profile->>'deploymentDigest'=p_digest
   AND profile->>'targetId'=p_target::text AND profile->>'chainId'=p_chain
   AND profile->>'clientId'=p_client AND profile->>'callback'=p_callback
   AND (profile->>'maximumDeadlineAt')::timestamptz>clock_timestamp();
 RETURN deadline;
END $$;
ALTER FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) TO openpc_control_reader;

-- Retain old signed operations and close the superseded entrypoints.
REVOKE EXECUTE ON FUNCTION openpc.explorer_cohort_deadline(text,text) FROM openpc_control_reader;
CREATE OR REPLACE FUNCTION openpc.operations_generation_requirements(p_schema jsonb,p_configuration jsonb)
RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT jsonb_agg(requirement ORDER BY requirement) FROM (
 SELECT 'SOURCE:C17_AUTHENTICATION' requirement
 UNION SELECT 'QUALIFICATION:'||key FROM jsonb_object_keys(p_configuration->'qualificationInputBindings') key
 UNION SELECT 'SECRET:'||section.key||'.'||field.key
 FROM jsonb_each(p_schema->'properties') section CROSS JOIN LATERAL jsonb_each(section.value->'properties') field
 WHERE field.value->>'$ref'='#/$defs/SecretRef'
 UNION SELECT phase||':'||component
 FROM jsonb_array_elements(p_schema->'x-openpc-settingCatalog') setting
 CROSS JOIN LATERAL jsonb_array_elements_text(setting->'componentRefs') component
 CROSS JOIN (VALUES('CONSUMER_STAGED'),('CONSUMER_EFFECTIVE')) phases(phase)
 UNION SELECT phase||':'||unit FROM (VALUES
 ('DU-PC-WORKBENCH'),('DU-PC-CONTROL'),('DU-PC-COMPILER'),('DU-PC-FLEET-CONTROL'),
 ('DU-PC-RUNTIME'),('DU-PC-FACT-BRIDGE'),('DU-ENVOY'),('DU-OTEL-COLLECTOR')) units(unit)
 CROSS JOIN (VALUES('UNIT_STAGED'),('UNIT_EFFECTIVE')) phases(phase)
 ) required;
$$;

CREATE OR REPLACE FUNCTION openpc.operations_generation_missing(p_environment text,p_generation uuid)
-- Native qualification reads acquire source fences and check the live clock.
-- Do not cache this readiness result under a statement-stable snapshot.
RETURNS jsonb LANGUAGE sql VOLATILE SET search_path=pg_catalog AS $$
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM control.operations_generation
 WHERE environment_id=p_environment AND generation_id=p_generation)
 THEN '["GENERATION:MISSING"]'::jsonb
 WHEN EXISTS (
   SELECT FROM control.operations_generation candidate
   CROSS JOIN LATERAL jsonb_each(candidate.candidate->'configuration'->'features') flag
   WHERE candidate.environment_id=p_environment AND candidate.generation_id=p_generation
     AND flag.value='true'::jsonb
 ) THEN '["FEATURE_COHORT_VERIFICATION_UNBOUND"]'::jsonb
 ELSE coalesce(jsonb_agg(requirement ORDER BY requirement),'[]'::jsonb) END
 FROM control.operations_generation g CROSS JOIN LATERAL jsonb_array_elements_text(g.requirements) requirement
 WHERE g.environment_id=p_environment AND g.generation_id=p_generation
 AND CASE WHEN requirement='SOURCE:C17_AUTHENTICATION'
 THEN NOT openpc.operations_generation_source_authenticated(p_environment,p_generation)
 WHEN requirement='QUALIFICATION:provider.read_retry_limit'
 THEN CASE WHEN (openpc.operations_source_current(p_environment,p_generation,'RETRY:EXECUTION')).source_digest IS NULL
   OR (openpc.operations_source_current(p_environment,p_generation,'RETRY:REVIEW')).source_digest IS NULL
  THEN true ELSE NOT coalesce(openpc.operations_provider_retry_qualification_bound(p_environment,p_generation),false) END
 ELSE (openpc.operations_source_current(p_environment,p_generation,requirement)).source_digest IS NULL END;
$$;

CREATE OR REPLACE FUNCTION openpc.check_runtime_ceiling_receipt(receipt control.audit_occurrence)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE ceiling control.platform_runtime_ceiling; candidate control.mutation_candidate;
 scope jsonb; expected jsonb; projection jsonb; root_scope jsonb;
 predecessor control.platform_runtime_ceiling; addition jsonb; allocations jsonb;
 prior_scope jsonb; catalogue_scope text; admission jsonb;
 prior_grants jsonb:='[]'; grants jsonb:='[]'; grant_row jsonb; bindings jsonb; scoped boolean;
 original_mode text; operation uuid; action text; target_valid boolean;
BEGIN
 IF receipt.catalog_operation_id<>'CFG-OP-ADMIT-RUNTIME-CEILING'
   OR receipt.aggregate_type<>'runtime-ceiling' OR receipt.before_existence<>0 OR receipt.before_revision<>0
   OR receipt.after_existence<>1 OR receipt.after_revision<>1
 THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-TRANSITION'; END IF;
 SELECT * INTO STRICT ceiling FROM control.platform_runtime_ceiling
  WHERE participant_id=receipt.participant_id AND privacy_domain_id=receipt.privacy_domain_id
   AND ceiling_id=receipt.aggregate_id AND operation_id=receipt.operation_id;
 candidate:=openpc.check_governed_configuration_receipt(receipt);
 scope:=openpc.business_cbor(ceiling.scope_cbor);
 admission:=openpc.business_cbor(ceiling.admission_cbor);
 IF NOT openpc.identity_envelope_scope_valid(ceiling.scope_cbor)
  OR NOT openpc.fact_producer_ceiling_facet_valid(scope->'1',ceiling.target_participant_id,ceiling.target_privacy_domain_id)
  OR scope#>'{2,1}' IS DISTINCT FROM jsonb_build_array(openpc.business_uuid(ceiling.target_participant_id))
  OR scope#>'{2,2}' IS DISTINCT FROM jsonb_build_array(openpc.business_uuid(ceiling.target_privacy_domain_id))
  OR scope#>'{2,4}' IS DISTINCT FROM '[]'::jsonb OR scope#>'{2,5}' IS DISTINCT FROM '[]'::jsonb
  OR jsonb_array_length(scope#>'{2,3}')=0 OR jsonb_array_length(scope#>'{2,6}')=0
  OR jsonb_array_length(scope#>'{2,7}')=0 OR scope->'5'<>'0'::jsonb
  OR scope->'6'<>'0'::jsonb OR scope->'7'<>'0'::jsonb
  OR (scope->>'3')::numeric<>extract(epoch FROM ceiling.valid_from)*1000000000
  OR (scope->>'4')::numeric<>extract(epoch FROM ceiling.valid_until)*1000000000
  OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(scope#>'{2,3}') r
    WHERE r!~'^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
 THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-SCOPE'; END IF;
 expected:=jsonb_build_object('0','pc.identity.platform-runtime-ceiling.v1',
  '1',openpc.business_uuid(ceiling.ceiling_id),'2',openpc.business_uuid(ceiling.participant_id),
  '3',openpc.business_uuid(ceiling.privacy_domain_id),'4',openpc.business_uuid(ceiling.platform_context_id),
  '5',ceiling.platform_epoch::numeric,'6',openpc.business_bytes(ceiling.platform_digest),
  '7',openpc.business_uuid(ceiling.target_participant_id),'8',openpc.business_uuid(ceiling.target_privacy_domain_id),
  '9',openpc.business_bytes(ceiling.scope_cbor),'10',openpc.business_uuid(ceiling.operation_id));
 IF ceiling.predecessor_id IS NOT NULL THEN
  expected:=expected||jsonb_build_object('0','pc.identity.platform-runtime-ceiling.v2',
    '11',openpc.business_uuid(ceiling.predecessor_id));
 END IF;
 IF ceiling.admission_digest<>sha256(ceiling.admission_cbor)
  OR ceiling.participant_id=ceiling.target_participant_id
 THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-BINDING'; END IF;
 SELECT openpc.business_cbor(root.scope_cbor) INTO STRICT root_scope FROM control.platform_context platform
  JOIN (SELECT platform_context_id,platform_authority_epoch,owner_participant_id,installation_privacy_domain_id,admission_digest,scope_cbor
    FROM control.platform_envelope_scope UNION ALL
    SELECT platform_context_id,platform_authority_epoch,owner_participant_id,installation_privacy_domain_id,admission_digest,scope_cbor
    FROM control.platform_envelope_scope_successor UNION ALL
    SELECT platform_context_id,platform_authority_epoch,owner_participant_id,installation_privacy_domain_id,admission_digest,scope_cbor
    FROM control.root_expiry_recovery_scope) root
   ON root.platform_context_id=platform.platform_context_id AND root.platform_authority_epoch=platform.authority_epoch
  WHERE platform.platform_context_id=ceiling.platform_context_id AND platform.state='ACTIVE'
   AND platform.owner_participant_id=ceiling.participant_id AND root.owner_participant_id=ceiling.participant_id
   AND root.installation_privacy_domain_id=ceiling.privacy_domain_id
   AND root.admission_digest=ceiling.platform_digest AND platform.authority_epoch=ceiling.platform_epoch::numeric;
 IF (scope->>'3')::numeric<(root_scope->>'3')::numeric
   OR (scope->>'4')::numeric>(root_scope->>'4')::numeric
   OR ceiling.valid_from>clock_timestamp() OR ceiling.valid_until<=clock_timestamp()
 THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-ROOT'; END IF;
 original_mode:=current_setting('openpc.context_mode'); operation:=openpc.current_operation_id(); action:=openpc.current_action_intent_id();
 PERFORM openpc.set_request_context('PARTICIPANT',ceiling.target_participant_id,ceiling.target_privacy_domain_id,operation,action,true);
 SELECT EXISTS(SELECT 1 FROM control.participant target JOIN control.privacy_domain privacy USING(participant_id)
  WHERE target.participant_id=ceiling.target_participant_id AND target.state='ACTIVE'
   AND privacy.privacy_domain_id=ceiling.target_privacy_domain_id AND privacy.state='ACTIVE'
   AND NOT EXISTS(SELECT 1 FROM control.platform_context p WHERE p.owner_participant_id=target.participant_id)) INTO target_valid;
 PERFORM openpc.set_request_context(original_mode,ceiling.participant_id,ceiling.privacy_domain_id,operation,action,true);
 IF NOT target_valid THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-TARGET'; END IF;
 -- A successor inherits the exact approved entries. Only a scoped candidate can append one.
 IF ceiling.predecessor_id IS NOT NULL THEN
  SELECT * INTO STRICT predecessor FROM control.platform_runtime_ceiling WHERE ceiling_id=ceiling.predecessor_id;
  prior_scope:=openpc.business_cbor(predecessor.scope_cbor);
  prior_grants:=coalesce(openpc.business_cbor(predecessor.admission_cbor)->'12','[]'::jsonb);
  grants:=prior_grants;
  addition:=candidate.candidate_document->'addition';
  scoped:=coalesce(addition->>'kind'='SCOPED_GRANT',false);
  IF scoped THEN
   grant_row:=jsonb_build_array(
    (SELECT jsonb_agg(binding ORDER BY binding COLLATE "C") FROM (
      SELECT DISTINCT value->>'binding' AS binding FROM jsonb_array_elements(addition->'allocations')
    ) refs), addition->'capabilityIds',addition->'riskClasses');
   grants:=grants||jsonb_build_array(grant_row);
  END IF;
 END IF;
 IF jsonb_array_length(grants)>0 THEN
  expected:=expected||jsonb_build_object('0','pc.identity.platform-runtime-ceiling.v3','12',grants);
 END IF;
 IF admission IS DISTINCT FROM expected THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-BINDING'; END IF;
 expected:=jsonb_build_object('resourceId',ceiling.ceiling_id::text,'platformContextId',ceiling.platform_context_id::text,
  'targetParticipantId',ceiling.target_participant_id::text,'targetPrivacyDomainId',ceiling.target_privacy_domain_id::text,
  'expectedPlatformEpoch',ceiling.platform_epoch,'expectedPlatformDigest','sha256:'||encode(ceiling.platform_digest,'hex'),
  'resourceIds',scope#>'{2,3}','capabilityIds',scope#>'{2,7}','riskClasses',scope#>'{2,6}',
  'validUntil',to_char(ceiling.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'expectedRevision','0','actionIntentId',receipt.action_intent_id,
  'actionIntentDigest','sha256:'||encode(receipt.action_intent_digest,'hex'),'reason',candidate.candidate_document->'reason');
 IF jsonb_array_length(scope#>'{1,3}')>0 THEN
  expected:=expected||jsonb_build_object('factPublicationTargetResourceIds',scope#>'{1,3}');
 END IF;
 IF ceiling.predecessor_id IS NOT NULL THEN
  IF addition->'allocations'='[]'::jsonb AND NOT scoped THEN
   IF scope-'1'-'3' IS DISTINCT FROM prior_scope-'1'-'3'
     OR NOT (scope#>'{1,3}') @> (prior_scope#>'{1,3}')
     OR (scope#>'{1,3}') = (prior_scope#>'{1,3}')
   THEN RAISE EXCEPTION 'DATA-6021-FACT-TARGET-ADDITION'; END IF;
   allocations:='[]'::jsonb;
  ELSE
  IF jsonb_typeof(addition->'allocations') IS DISTINCT FROM 'array'
   OR jsonb_array_length(addition->'allocations') NOT BETWEEN 1 AND 256
   OR scope #- '{2,3}' #- '{3}' IS DISTINCT FROM prior_scope #- '{2,3}' #- '{3}'
  THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-ADDITION'; END IF;
  -- Catalogue writers serialize allocation changes under this same recipient key.
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('openpc-contract-allocation:'||
   ceiling.target_participant_id::text||':'||ceiling.target_privacy_domain_id::text,0))
  THEN RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='PC-DATA-6007'; END IF;
  catalogue_scope:=current_setting('openpc.platform_catalogue_context_id',true);
  PERFORM set_config('openpc.platform_catalogue_context_id',ceiling.platform_context_id::text,true);
  WITH eligible AS (
   SELECT allocation.allocation_id,allocation.revision,binding.runtime_binding_id
   FROM jsonb_array_elements(addition->'allocations') requested
   JOIN control.platform_contract_allocation allocation ON allocation.allocation_id::text=requested->>'id'
   JOIN control.platform_contract_projection binding USING(platform_context_id,recipient_participant_id,recipient_privacy_domain_id,allocation_id)
   JOIN control.platform_contract_version version ON version.platform_context_id=allocation.platform_context_id
    AND version.platform_contract_version_id=allocation.platform_contract_version_id
   JOIN control.platform_contract contract ON contract.platform_context_id=version.platform_context_id
    AND contract.platform_contract_id=version.platform_contract_id
   WHERE allocation.platform_context_id=ceiling.platform_context_id
    AND allocation.recipient_participant_id=ceiling.target_participant_id
    AND allocation.recipient_privacy_domain_id=ceiling.target_privacy_domain_id
    AND allocation.state='ACTIVE' AND version.state='ACTIVE' AND contract.state='ACTIVE'
    AND (scoped OR NOT (prior_scope#>'{2,3}') ? ('urn:openpc:resource:'||binding.runtime_binding_id::text))
   ORDER BY allocation.allocation_id FOR SHARE OF allocation,version,contract NOWAIT
  )
  SELECT jsonb_agg(jsonb_build_object('id',allocation_id::text,'revision',revision::text,
    'binding','urn:openpc:resource:'||runtime_binding_id::text) ORDER BY allocation_id)
   INTO allocations FROM eligible;
  PERFORM set_config('openpc.platform_catalogue_context_id',coalesce(catalogue_scope,''),true);
  IF allocations IS DISTINCT FROM addition->'allocations'
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='PC-DATA-6007'; END IF;
  IF scoped THEN
   IF (scope#>'{2,3}') IS DISTINCT FROM (prior_scope#>'{2,3}')
    OR jsonb_typeof(grant_row->1) IS DISTINCT FROM 'array'
    OR jsonb_typeof(grant_row->2) IS DISTINCT FROM 'array'
    OR jsonb_array_length(grant_row->1)>7
    OR (grant_row->1='[]'::jsonb AND grant_row->2 IS DISTINCT FROM '["LOW"]'::jsonb)
    OR jsonb_array_length(grant_row->2) NOT BETWEEN 1 AND 4
    OR (grant_row->1) IS DISTINCT FROM (
      SELECT coalesce(jsonb_agg(v ORDER BY v COLLATE "C"),'[]'::jsonb) FROM (
        SELECT DISTINCT v FROM jsonb_array_elements_text(grant_row->1) AS x(v)
        WHERE v IN ('ACCESS_LIST_DISCLOSURE','CALL_RESULT_DISCLOSURE','GAS_ESTIMATE_DISCLOSURE',
         'MULTI_CALL_SIMULATION_DISCLOSURE','OPERATION_STATUS_DISCLOSURE','SIGNED_TRANSACTION_SUBMISSION',
         'UNSIGNED_TRANSACTION_PREPARATION')
      ) caps)
    OR (grant_row->2) IS DISTINCT FROM (
      SELECT jsonb_agg(v ORDER BY v COLLATE "C") FROM (
        SELECT DISTINCT v FROM jsonb_array_elements_text(grant_row->2) AS x(v)
        WHERE v IN ('BREAK_GLASS','HIGH','LOW','STANDARD')
      ) risks)
    OR EXISTS (SELECT 1 FROM jsonb_array_elements(prior_grants||jsonb_build_array(jsonb_build_array(
      prior_scope#>'{2,3}',prior_scope#>'{2,7}',prior_scope#>'{2,6}'))) g
      WHERE (g->0) @> (grant_row->0) AND (g->1) @> (grant_row->1) AND (g->2) @> (grant_row->2))
   THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-ADDITION'; END IF;
  ELSE
   SELECT jsonb_agg(binding ORDER BY binding COLLATE "C") INTO bindings FROM (
    SELECT jsonb_array_elements_text(prior_scope#>'{2,3}') AS binding
    UNION SELECT value->>'binding' FROM jsonb_array_elements(allocations)
   ) resources;
   IF (scope#>'{2,3}') IS DISTINCT FROM bindings
   THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='PC-DATA-6007'; END IF;
  END IF;
  END IF;
  expected:=expected||jsonb_build_object('addition',jsonb_build_object(
   'predecessorId',predecessor.ceiling_id::text,'predecessorDigest','sha256:'||encode(predecessor.admission_digest,'hex'),
   'allocations',allocations)|| CASE WHEN scoped THEN
    jsonb_build_object('kind','SCOPED_GRANT','capabilityIds',grant_row->1,'riskClasses',grant_row->2)
    ELSE '{}'::jsonb END);
 END IF;
 IF candidate.candidate_document IS DISTINCT FROM expected
 THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-CANDIDATE'; END IF;
 projection:=jsonb_build_object('0',openpc.business_uuid(ceiling.platform_context_id),'1',ceiling.platform_epoch::numeric,
  '2',openpc.business_bytes(ceiling.platform_digest),'3',openpc.business_uuid(ceiling.target_participant_id),
  '4',openpc.business_uuid(ceiling.target_privacy_domain_id),'5',openpc.business_bytes(sha256(ceiling.scope_cbor)),
  '6',openpc.business_bytes(ceiling.admission_digest),'7','ADMITTED');
 IF openpc.business_cbor(receipt.after_state_preimage)->8 IS DISTINCT FROM projection
 THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-PROJECTION'; END IF;
END $$;

-- Restore the platform-only callers of retry probes.
CREATE OR REPLACE FUNCTION openpc.read_provider_retry_probe_source(p_reference jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE p control.provider_profile; o control.provider_probe_observation; w control.configuration_work;
 e control.outbox_event; a control.mutation_evidence;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF current_setting('role') NOT IN ('openpc_control_owner','openpc_operations_qualification_owner')
  OR current_setting('transaction_isolation')<>'read committed' OR current_setting('row_security')<>'on'
  OR current_setting('session_replication_role')<>'origin'
  OR current_setting('openpc.context_mode',true) IS DISTINCT FROM 'PARTICIPANT'
  OR NOT (openpc.current_action_intent_id()='ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
  OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls))
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_CONTEXT'; END IF;
 IF jsonb_typeof(p_reference) IS DISTINCT FROM 'object' OR octet_length(p_reference::text)>4096
  OR (SELECT count(*) FROM jsonb_object_keys(p_reference))<>10
  OR NOT p_reference ?& ARRAY['providerProfileId','observationId','qualificationWorkId','operationId','resultEventId','artifactDigest','configurationDigest','observationDigest','resultReceiptDigest','authorizationEvidenceDigest']
  OR EXISTS(SELECT 1 FROM jsonb_each(p_reference) item WHERE jsonb_typeof(item.value)<>'string')
  OR coalesce(p_reference->>'providerProfileId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'observationId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'qualificationWorkId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'operationId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'resultEventId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'artifactDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'configurationDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'observationDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'resultReceiptDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'authorizationEvidenceDigest','') !~ '^sha256:[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_REFERENCE'; END IF;
 SELECT * INTO STRICT p FROM control.provider_profile
  WHERE provider_profile_id=(p_reference->>'providerProfileId')::uuid
   AND openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id);
 SELECT * INTO STRICT o FROM control.provider_probe_observation
  WHERE observation_id=(p_reference->>'observationId')::uuid AND provider_profile_id=p.provider_profile_id
   AND participant_id=p.participant_id AND privacy_domain_id=p.privacy_domain_id;
 SELECT * INTO STRICT w FROM control.configuration_work
  WHERE configuration_work_id=(p_reference->>'qualificationWorkId')::uuid AND resource_id=p.provider_profile_id
   AND participant_id=p.participant_id AND privacy_domain_id=p.privacy_domain_id;
 IF o.state IS DISTINCT FROM 'OBSERVED' OR o.observed_revision IS DISTINCT FROM o.source_revision+1
  OR o.input_digest IS DISTINCT FROM p_reference->>'artifactDigest'
  OR o.configuration_digest IS DISTINCT FROM p_reference->>'configurationDigest'
  OR o.observation_digest IS DISTINCT FROM p_reference->>'observationDigest'
  OR o.completed_at IS NULL OR o.valid_until IS NULL OR o.valid_until<=o.completed_at
  OR w.work_kind IS DISTINCT FROM 'PROVIDER_QUALIFICATION' OR w.state NOT IN ('COMPLETED','FAILED')
  OR w.operation_id IS DISTINCT FROM (p_reference->>'operationId')::uuid
  OR w.input_digest IS DISTINCT FROM o.input_digest OR w.configuration_digest IS DISTINCT FROM o.configuration_digest
  OR w.result_receipt_digest IS DISTINCT FROM p_reference->>'resultReceiptDigest'
  OR w.result_event_id IS DISTINCT FROM (p_reference->>'resultEventId')::uuid
  OR w.completed_at IS NULL OR w.result_receipt IS NULL OR w.completed_at<o.completed_at
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 SELECT * INTO STRICT e FROM control.outbox_event WHERE event_id=w.result_event_id
  AND participant_id=w.participant_id AND privacy_domain_id=w.privacy_domain_id;
 SELECT * INTO STRICT a FROM control.mutation_evidence WHERE operation_id=w.operation_id
  AND participant_id=w.participant_id AND privacy_domain_id=w.privacy_domain_id;
 IF e.aggregate_type IS DISTINCT FROM 'provider-profile' OR e.aggregate_id IS DISTINCT FROM p.provider_profile_id
  OR e.event_type IS DISTINCT FROM (CASE w.state WHEN 'COMPLETED' THEN 'provider-profile.qualified.v1' ELSE 'provider-profile.qualification-failed.v1' END)
  OR e.payload_cbor IS DISTINCT FROM convert_to(openpc.signing_canonical_json(w.result_receipt),'UTF8')
  OR e.payload_digest IS DISTINCT FROM sha256(e.payload_cbor)
  OR 'sha256:'||encode(e.payload_digest,'hex') IS DISTINCT FROM w.result_receipt_digest
  OR a.action_intent_id IS DISTINCT FROM 'ACT-PROVIDER_APPROVE_QUALIFICATION-V1'
  OR a.catalog_operation_id IS DISTINCT FROM 'CFG-OP-QUALIFY-PROVIDER-PROFILE'
  OR a.aggregate_type IS DISTINCT FROM 'provider-profile'
  OR a.aggregate_id IS DISTINCT FROM p.provider_profile_id OR a.aggregate_version IS DISTINCT FROM o.observed_revision+1
  OR a.evidence_digest IS DISTINCT FROM sha256(a.evidence_cbor)
  OR 'sha256:'||encode(a.evidence_digest,'hex') IS DISTINCT FROM p_reference->>'authorizationEvidenceDigest'
  OR octet_length(a.cose_sign1) NOT BETWEEN 1 AND 4194304 OR e.cose_sign1 IS DISTINCT FROM a.cose_sign1
  OR octet_length(a.evidence_cbor) NOT BETWEEN 1 AND 4194304
  OR octet_length(e.payload_cbor) NOT BETWEEN 1 AND 4194304
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 IF w.state='COMPLETED' AND (
  w.result_receipt->>'liveObservationId' IS DISTINCT FROM o.observation_id::text
  OR w.result_receipt->>'liveObservationDigest' IS DISTINCT FROM o.observation_digest
  OR w.result_receipt->'liveObservation' IS DISTINCT FROM o.observation
  OR w.result_receipt->>'artifactDigest' IS DISTINCT FROM o.input_digest
  OR w.result_receipt->>'resourceId' IS DISTINCT FROM p.provider_profile_id::text
  OR w.result_receipt->>'workKind' IS DISTINCT FROM 'PROVIDER_QUALIFICATION'
  OR w.result_receipt->>'consumer' IS DISTINCT FROM 'LS-MULTI-RPC'
  OR jsonb_typeof(w.result_receipt->'artifactCbor') IS DISTINCT FROM 'array')
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 IF w.state='FAILED' AND (w.result_receipt->>'resourceId' IS DISTINCT FROM p.provider_profile_id::text
  OR w.result_receipt->>'workKind' IS DISTINCT FROM 'PROVIDER_QUALIFICATION'
  OR w.result_receipt->'terminal' IS DISTINCT FROM 'true'::jsonb
  OR w.result_receipt->>'errorCode' IS DISTINCT FROM w.last_error_code)
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 -- The retained COSE authorizes the original mutation. It is NOT a signature
 -- over this result payload or an operations qualification receipt.
 RETURN jsonb_build_object('reference',p_reference,'participantId',p.participant_id,'privacyDomainId',p.privacy_domain_id,
  'workState',w.state,'sourceRevision',o.source_revision::text,'observedRevision',o.observed_revision::text,
  'validUntilMs',floor(extract(epoch from o.valid_until)*1000)::text,
  'completedAtMs',floor(extract(epoch from w.completed_at)*1000)::text,
  'observation',o.observation,'resultReceipt',w.result_receipt,
  'resultPayloadHex',encode(e.payload_cbor,'hex'),'authorizationEvidenceHex',encode(a.evidence_cbor,'hex'),
  'authorizationCoseHex',encode(a.cose_sign1,'hex'));
EXCEPTION WHEN NO_DATA_FOUND OR TOO_MANY_ROWS THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE';
END $$;

CREATE OR REPLACE FUNCTION openpc.lock_provider_retry_probe_source(p_reference jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE pid uuid; privacy uuid; p control.provider_profile; o control.provider_probe_observation;
 w control.configuration_work; input_id uuid; installation_id uuid; current_generation_id uuid; history jsonb;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF current_setting('role') NOT IN ('openpc_control_owner','openpc_operations_qualification_owner')
  OR current_setting('transaction_isolation')<>'read committed' OR current_setting('row_security')<>'on'
  OR current_setting('session_replication_role')<>'origin'
  OR current_setting('openpc.context_mode',true) IS DISTINCT FROM 'PARTICIPANT'
  OR NOT (openpc.current_action_intent_id()='ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
  OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls))
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_CONTEXT'; END IF;
 IF jsonb_typeof(p_reference) IS DISTINCT FROM 'object' OR octet_length(p_reference::text)>4096
  OR (SELECT count(*) FROM jsonb_object_keys(p_reference))<>10
  OR NOT p_reference ?& ARRAY['providerProfileId','observationId','qualificationWorkId','operationId','resultEventId','artifactDigest','configurationDigest','observationDigest','resultReceiptDigest','authorizationEvidenceDigest']
  OR EXISTS(SELECT 1 FROM jsonb_each(p_reference) item WHERE jsonb_typeof(item.value)<>'string')
  OR coalesce(p_reference->>'providerProfileId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'observationId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'qualificationWorkId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'operationId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'resultEventId','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  OR coalesce(p_reference->>'artifactDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'configurationDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'observationDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'resultReceiptDigest','') !~ '^sha256:[0-9a-f]{64}$'
  OR coalesce(p_reference->>'authorizationEvidenceDigest','') !~ '^sha256:[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_REFERENCE'; END IF;
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 -- Parent roots precede native source rows. NOWAIT/try-lock fail closed when an
 -- outer generation/qualification consumer already owns a different fence.
 PERFORM 1 FROM control.participant WHERE participant_id=pid AND state='ACTIVE' AND archived_at IS NULL FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 PERFORM 1 FROM control.privacy_domain WHERE participant_id=pid AND privacy_domain_id=privacy AND state='ACTIVE' FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('module-admission:'||pid::text||':'||privacy::text,0))
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('openpc-policy-generations:'||pid::text||':'||privacy::text,0))
 THEN RAISE EXCEPTION 'PC-DATA-6007'; END IF;
 SELECT * INTO STRICT p FROM control.provider_profile WHERE provider_profile_id=(p_reference->>'providerProfileId')::uuid
  AND participant_id=pid AND privacy_domain_id=privacy FOR SHARE NOWAIT;
 SELECT * INTO STRICT o FROM control.provider_probe_observation WHERE observation_id=(p_reference->>'observationId')::uuid
  AND participant_id=pid AND privacy_domain_id=privacy FOR SHARE NOWAIT;
 SELECT * INTO STRICT w FROM control.configuration_work WHERE configuration_work_id=(p_reference->>'qualificationWorkId')::uuid
  AND participant_id=pid AND privacy_domain_id=privacy FOR SHARE NOWAIT;
 IF p.state NOT IN ('QUALIFIED','ACTIVE') OR p.qualification_observation_id IS DISTINCT FROM o.observation_id
  OR p.behavior_fingerprint IS DISTINCT FROM o.input_digest OR p.revision IS DISTINCT FROM o.observed_revision+2
  OR w.state IS DISTINCT FROM 'COMPLETED' OR o.valid_until<=clock_timestamp()
  OR (SELECT count(*) FROM control.configuration_work q WHERE q.participant_id=pid AND q.privacy_domain_id=privacy
      AND q.resource_id=p.provider_profile_id AND q.work_kind='PROVIDER_QUALIFICATION' AND q.state='COMPLETED'
      AND q.result_receipt->>'liveObservationId'=o.observation_id::text
      AND q.result_receipt->>'liveObservationDigest'=o.observation_digest)<>1
 THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 SELECT c.runtime_configuration_input_id,c.module_installation_id,c.module_configuration_generation_id
  INTO STRICT input_id,installation_id,current_generation_id FROM control.runtime_configuration_input_current_metadata c
  WHERE c.participant_id=pid AND c.privacy_domain_id=privacy AND c.active
   AND 'sha256:'||encode(c.configuration_digest,'hex')=w.configuration_digest;
 PERFORM 1 FROM control.module_installation WHERE module_installation_id=installation_id
  AND participant_id=pid AND privacy_domain_id=privacy AND state='ENABLED' FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 PERFORM 1 FROM control.module_configuration_generation WHERE generation_id=current_generation_id
  AND module_installation_id=installation_id AND participant_id=pid AND privacy_domain_id=privacy AND active FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 PERFORM 1 FROM control.runtime_configuration_input WHERE runtime_configuration_input_id=input_id
  AND participant_id=pid AND privacy_domain_id=privacy AND selected FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 -- Re-read the existing current view after all physical fences are held.
 PERFORM 1 FROM control.runtime_configuration_input_current_metadata WHERE runtime_configuration_input_id=input_id
  AND participant_id=pid AND privacy_domain_id=privacy AND module_installation_id=installation_id
  AND module_configuration_generation_id=current_generation_id AND 'sha256:'||encode(configuration_digest,'hex')=w.configuration_digest;
 IF NOT FOUND OR o.valid_until<=clock_timestamp() THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 history:=openpc.read_provider_retry_probe_source(p_reference);
 IF o.valid_until<=clock_timestamp() THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE'; END IF;
 RETURN jsonb_build_object('history',history,'configurationInputId',input_id,
  'moduleInstallationId',installation_id,'moduleConfigurationGenerationId',current_generation_id);
EXCEPTION WHEN NO_DATA_FOUND OR TOO_MANY_ROWS THEN RAISE EXCEPTION 'OPS_PROVIDER_PROBE_SOURCE_UNAVAILABLE';
 WHEN lock_not_available THEN RAISE EXCEPTION 'PC-DATA-6007';
END $$;
