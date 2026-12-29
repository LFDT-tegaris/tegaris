-- OPENPC CONTROL-API SECURITY TAIL

SET ROLE openpc_control_owner;

CREATE OR REPLACE FUNCTION openpc.check_runtime_ceiling_receipt(receipt control.audit_occurrence)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE ceiling control.platform_runtime_ceiling; candidate control.mutation_candidate;
 scope jsonb; expected jsonb; projection jsonb; root_scope jsonb;
 predecessor control.platform_runtime_ceiling; addition jsonb; allocations jsonb;
 prior_scope jsonb; catalogue_scope text; admission jsonb;
 prior_grants jsonb:='[]'; grants jsonb:='[]'; grant_row jsonb; bindings jsonb; scoped boolean; profile_ref jsonb;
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
  profile_ref:=addition->'explorerProfile';
  IF profile_ref IS NOT NULL THEN
   IF NOT scoped OR addition->'allocations' IS DISTINCT FROM '[]'::jsonb
     OR addition->'capabilityIds' IS DISTINCT FROM '[]'::jsonb
     OR addition->'riskClasses' IS DISTINCT FROM '["LOW"]'::jsonb
   THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-PROFILE'; END IF;
   PERFORM openpc.set_request_context('PARTICIPANT',ceiling.target_participant_id,ceiling.target_privacy_domain_id,operation,action,true);
   PERFORM pg_advisory_xact_lock_shared(hashtextextended('privacy-explorer-profile:'||(profile_ref->>'id'),0));
   SELECT EXISTS(SELECT FROM control.privacy_explorer_profile p
    WHERE p.registration_id=(profile_ref->>'id')::uuid
     AND p.participant_id=ceiling.target_participant_id AND p.privacy_domain_id=ceiling.target_privacy_domain_id
     AND p.state='REGISTERED' AND p.revocation_operation_id IS NULL
     AND profile_ref=jsonb_build_object('id',p.registration_id::text,'digest',p.profile_digest)
     AND p.profile_digest=p.profile->>'digest'
     AND p.profile_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(p.profile-'digest'),'UTF8')),'hex')
     AND (p.profile->>'maximumDeadlineAt')::timestamptz>clock_timestamp()) INTO target_valid;
   PERFORM openpc.set_request_context(original_mode,ceiling.participant_id,ceiling.privacy_domain_id,operation,action,true);
   IF NOT target_valid THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-PROFILE'; END IF;
   grant_row:=jsonb_build_array(jsonb_build_array('urn:openpc:resource:'||(profile_ref->>'id')),addition->'capabilityIds',addition->'riskClasses');
   grants:=prior_grants||jsonb_build_array(grant_row);
  ELSIF scoped THEN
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
  IF profile_ref IS NOT NULL THEN
   allocations:='[]'::jsonb;
   IF scope-'3' IS DISTINCT FROM prior_scope-'3' THEN RAISE EXCEPTION 'DATA-6021-RUNTIME-CEILING-PROFILE'; END IF;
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
  END IF;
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
   'allocations',allocations)|| CASE WHEN profile_ref IS NOT NULL THEN
    jsonb_build_object('explorerProfile',profile_ref) ELSE '{}'::jsonb END || CASE WHEN scoped THEN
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
