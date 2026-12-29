import { factArtifactUpdateOperation } from '../../../../packages/security-kernel/src/fact-types.ts';
import { platformScopeRowsSql } from './current-platform-envelope.ts';
import { runtimeCeilingOperation } from '../../../../packages/security-kernel/src/runtime-ceiling-operation.ts';

/** First runtime admission reuses the ordinary independently approved receipt.
 * It is a terminal bound only; no assignment, session or policy is created. */
export const runtimeCeilingGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.fact_producer_ceiling_facet_valid(facet jsonb,p_target uuid,p_privacy uuid)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE expected jsonb; resources jsonb;
BEGIN
 resources:=facet->'3';
 IF jsonb_typeof(resources) IS DISTINCT FROM 'array' OR jsonb_array_length(resources)>256 THEN RETURN false; END IF;
 IF resources='[]'::jsonb THEN
  expected:=jsonb_build_object('1','[]'::jsonb,'2','[]'::jsonb,'3','[]'::jsonb,
   '4','[]'::jsonb,'5','[]'::jsonb,'6','[]'::jsonb,'7','[]'::jsonb);
 ELSE
  IF EXISTS(SELECT 1 FROM jsonb_array_elements_text(resources) r
   WHERE r!~'^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
   OR resources IS DISTINCT FROM (SELECT jsonb_agg(value ORDER BY value COLLATE "C")
     FROM (SELECT DISTINCT value FROM jsonb_array_elements_text(resources)) ordered)
  THEN RETURN false; END IF;
  expected:=jsonb_build_object('1',jsonb_build_array(openpc.business_uuid(p_target)),
   '2',jsonb_build_array(openpc.business_uuid(p_privacy)),'3',resources,
   '4','[]'::jsonb,'5','[]'::jsonb,'6',jsonb_build_array('STANDARD'),
   '7',jsonb_build_array('${factArtifactUpdateOperation.actionIntentId}'));
 END IF;
 RETURN facet=expected;
END $$;

CREATE OR REPLACE FUNCTION openpc.check_runtime_ceiling_receipt(receipt control.audit_occurrence)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE ceiling control.platform_runtime_ceiling; candidate control.mutation_candidate;
 scope jsonb; expected jsonb; projection jsonb; root_scope jsonb;
 predecessor control.platform_runtime_ceiling; addition jsonb; allocations jsonb;
 prior_scope jsonb; catalogue_scope text; admission jsonb;
 prior_grants jsonb:='[]'; grants jsonb:='[]'; grant_row jsonb; bindings jsonb; scoped boolean;
 original_mode text; operation uuid; action text; target_valid boolean;
BEGIN
 IF receipt.catalog_operation_id<>'${runtimeCeilingOperation.catalogOperationId}'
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

CREATE OR REPLACE FUNCTION openpc.guard_runtime_ceiling()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PC-AUTH-0005-RUNTIME-CEILING-IMMUTABLE'; END IF;
 PERFORM openpc.assert_request_context(true);
 IF NEW.participant_id<>openpc.current_participant_id() OR NEW.privacy_domain_id<>openpc.current_privacy_domain_id()
  OR NEW.operation_id<>openpc.current_operation_id()
  OR openpc.current_action_intent_id()<>'${runtimeCeilingOperation.actionIntentId}'
 THEN RAISE EXCEPTION 'PC-AUTH-0005-RUNTIME-CEILING-CONTEXT'; END IF;
 -- Unlinked admissions remain non-overlapping. A linked addition compares
 -- against the single current head under the same serializable scope lock.
 IF current_setting('transaction_isolation')<>'serializable'
 THEN RAISE EXCEPTION 'PC-AUTH-0005-RUNTIME-CEILING-ISOLATION'; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('runtime-ceiling:'||
   NEW.platform_context_id::text||':'||NEW.target_participant_id::text||':'||NEW.target_privacy_domain_id::text,0))
 THEN RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='PC-DATA-6007'; END IF;
 IF NEW.predecessor_id IS NOT NULL THEN
  IF NOT EXISTS(
   SELECT 1 FROM control.platform_runtime_ceiling previous
   WHERE previous.ceiling_id=NEW.predecessor_id
    AND previous.platform_context_id=NEW.platform_context_id
    AND previous.platform_epoch=NEW.platform_epoch AND previous.platform_digest=NEW.platform_digest
    AND previous.participant_id=NEW.participant_id AND previous.privacy_domain_id=NEW.privacy_domain_id
    AND previous.target_participant_id=NEW.target_participant_id
    AND previous.target_privacy_domain_id=NEW.target_privacy_domain_id
    AND NEW.valid_until=previous.valid_until AND NEW.valid_from>=previous.valid_from
    AND openpc.runtime_ceiling_head(previous.ceiling_id,previous.admission_digest,previous.platform_context_id,
      previous.target_participant_id,previous.target_privacy_domain_id)
  ) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='PC-DATA-6007'; END IF;
 ELSIF EXISTS(SELECT 1 FROM control.platform_runtime_ceiling previous
   WHERE previous.platform_context_id=NEW.platform_context_id
    AND previous.target_participant_id=NEW.target_participant_id
    AND previous.target_privacy_domain_id=NEW.target_privacy_domain_id
    AND previous.valid_from<NEW.valid_until AND previous.valid_until>NEW.valid_from)
 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='PC-DATA-6007',
   CONSTRAINT='platform_runtime_ceiling_nonoverlap'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER runtime_ceiling_immutable BEFORE INSERT OR UPDATE OR DELETE ON control.platform_runtime_ceiling
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_ceiling();

CREATE OR REPLACE FUNCTION openpc.require_runtime_ceiling_receipt()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE receipt control.audit_occurrence;
BEGIN
 SELECT * INTO STRICT receipt FROM control.audit_occurrence WHERE participant_id=NEW.participant_id
  AND privacy_domain_id=NEW.privacy_domain_id AND aggregate_type='runtime-ceiling' AND aggregate_id=NEW.ceiling_id
  AND operation_id=NEW.operation_id AND catalog_operation_id='${runtimeCeilingOperation.catalogOperationId}';
 PERFORM openpc.check_runtime_ceiling_receipt(receipt);
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER runtime_ceiling_receipt AFTER INSERT ON control.platform_runtime_ceiling
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_runtime_ceiling_receipt();

-- Resolve only a row already visible to the exact owner or target scope. The
-- temporary owner context reads its signed receipt/root and is always restored.
CREATE OR REPLACE FUNCTION openpc.runtime_ceiling_current(p_digest bytea,p_platform uuid,p_target uuid,p_privacy uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE ceiling control.platform_runtime_ceiling; original_mode text; original_participant uuid; original_privacy uuid;
 operation uuid; action text; result boolean;
BEGIN
 PERFORM openpc.assert_request_context(false);
 SELECT * INTO ceiling FROM control.platform_runtime_ceiling WHERE admission_digest=p_digest
  AND platform_context_id=p_platform AND target_participant_id=p_target AND target_privacy_domain_id=p_privacy
  AND valid_from<=clock_timestamp() AND valid_until>clock_timestamp();
 IF NOT FOUND THEN RETURN false; END IF;
 original_mode:=current_setting('openpc.context_mode'); original_participant:=openpc.current_participant_id();
 original_privacy:=openpc.current_privacy_domain_id(); operation:=openpc.current_operation_id(); action:=openpc.current_action_intent_id();
 PERFORM openpc.set_request_context('PARTICIPANT',ceiling.participant_id,ceiling.privacy_domain_id,operation,action,true);
 SELECT EXISTS(SELECT 1 FROM control.platform_context platform JOIN ${platformScopeRowsSql} root
   ON root.platform_context_id=platform.platform_context_id AND root.platform_authority_epoch=platform.authority_epoch
  JOIN control.audit_occurrence receipt ON receipt.participant_id=ceiling.participant_id AND receipt.privacy_domain_id=ceiling.privacy_domain_id
   AND receipt.operation_id=ceiling.operation_id AND receipt.aggregate_id=ceiling.ceiling_id
   AND receipt.aggregate_type='runtime-ceiling' AND receipt.catalog_operation_id='${runtimeCeilingOperation.catalogOperationId}'
   AND receipt.after_existence=1 AND receipt.after_revision=1
  JOIN control.idempotency_record committed ON committed.participant_id=receipt.participant_id
   AND committed.privacy_domain_id=receipt.privacy_domain_id AND committed.operation_id=receipt.operation_id
   AND committed.terminal_state='COMMITTED'
  WHERE platform.platform_context_id=p_platform AND platform.state='ACTIVE'
   AND platform.authority_epoch=ceiling.platform_epoch::numeric AND platform.owner_participant_id=ceiling.participant_id
   AND root.owner_participant_id=ceiling.participant_id AND root.installation_privacy_domain_id=ceiling.privacy_domain_id
   AND root.admission_digest=ceiling.platform_digest) INTO result;
 PERFORM openpc.set_request_context(original_mode,original_participant,original_privacy,operation,action,original_privacy IS NOT NULL);
 RETURN coalesce(result,false);
END $$;

-- A committed successor is the only source for new envelope issuance.
CREATE OR REPLACE FUNCTION openpc.runtime_ceiling_head(p_id uuid,p_digest bytea,p_platform uuid,p_target uuid,p_privacy uuid)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT NOT EXISTS(SELECT 1 FROM control.platform_runtime_ceiling successor WHERE successor.predecessor_id=p_id)
  AND openpc.runtime_ceiling_current(p_digest,p_platform,p_target,p_privacy);
$$;
REVOKE ALL ON FUNCTION openpc.runtime_ceiling_head(uuid,bytea,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_ceiling_head(uuid,bytea,uuid,uuid,uuid)
 TO openpc_control_owner,openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;

CREATE OR REPLACE FUNCTION openpc.runtime_scope_within_ceiling(scope jsonb,ceiling jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE dimension integer; facet integer;
BEGIN
 IF jsonb_typeof(scope) IS DISTINCT FROM 'object'
  OR (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(scope) key) IS DISTINCT FROM ARRAY['1','2','3','4','5','6','7']
  OR jsonb_typeof(scope->'1') IS DISTINCT FROM 'object'
  OR (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(scope->'1') key) IS DISTINCT FROM ARRAY['1','2','3','4','5','6','7']
  OR jsonb_typeof(scope->'2') IS DISTINCT FROM 'object'
  OR (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(scope->'2') key) IS DISTINCT FROM ARRAY['1','2','3','4','5','6','7']
  OR jsonb_typeof(scope->'3') IS DISTINCT FROM 'number' OR jsonb_typeof(scope->'4') IS DISTINCT FROM 'number'
  OR jsonb_typeof(scope->'5') IS DISTINCT FROM 'number' OR jsonb_typeof(scope->'6') IS DISTINCT FROM 'number'
  OR jsonb_typeof(scope->'7') IS DISTINCT FROM 'number'
 THEN RETURN false; END IF;
 IF (scope->>'3')::numeric<(ceiling->>'3')::numeric OR (scope->>'4')::numeric>(ceiling->>'4')::numeric
  OR (scope->>'4')::numeric<=(scope->>'3')::numeric
  OR (scope->>'5')::integer<(ceiling->>'5')::integer OR (scope->>'6')::integer<(ceiling->>'6')::integer
  OR (scope->>'7')::integer>(ceiling->>'7')::integer
  OR scope->'5' NOT IN ('0'::jsonb,'1'::jsonb) OR scope->'6' NOT IN ('0'::jsonb,'1'::jsonb)
  OR (scope->>'7')::numeric<0 OR mod((scope->>'7')::numeric,1)<>0
 THEN RETURN false; END IF;
 FOR facet IN 1..2 LOOP
  FOR dimension IN 1..7 LOOP
   IF jsonb_typeof(scope#>ARRAY[facet::text,dimension::text]) IS DISTINCT FROM 'array'
    OR NOT (ceiling#>ARRAY[facet::text,dimension::text]) @> (scope#>ARRAY[facet::text,dimension::text])
   THEN RETURN false; END IF;
  END LOOP;
 END LOOP;
 RETURN true;
END $$;
CREATE OR REPLACE FUNCTION openpc.runtime_proposal_ceiling_bound(proposal jsonb,p_target uuid,issued boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE ceiling control.platform_runtime_ceiling; maximum jsonb; grant_row jsonb; matched boolean;
BEGIN
 IF proposal->'3' IS DISTINCT FROM openpc.business_uuid(p_target) THEN RETURN false; END IF;
 -- Empty invocation capability sets do not imply absence of runtime scope.
 IF NOT EXISTS(SELECT 1 FROM jsonb_each(proposal#>'{8,2}') d WHERE d.value<>'[]'::jsonb)
  AND NOT EXISTS(SELECT 1 FROM jsonb_each(proposal#>'{9,2}') d WHERE d.value<>'[]'::jsonb)
  AND NOT (proposal#>'{8,1,7}') ? '${factArtifactUpdateOperation.actionIntentId}'
  AND NOT (proposal#>'{9,1,7}') ? '${factArtifactUpdateOperation.actionIntentId}'
 THEN RETURN true; END IF;
 SELECT * INTO ceiling FROM control.platform_runtime_ceiling
  WHERE openpc.business_uuid(platform_context_id)=proposal#>'{10,3}'
   AND to_jsonb(platform_epoch::numeric)=proposal#>'{10,4}' AND target_participant_id=p_target
   AND openpc.business_bytes(admission_digest)=proposal#>'{10,5}'
   AND (proposal#>'{8,2,2}'=jsonb_build_array(openpc.business_uuid(target_privacy_domain_id))
     OR proposal#>'{8,1,2}'=jsonb_build_array(openpc.business_uuid(target_privacy_domain_id))
     OR proposal#>'{9,2,2}'=jsonb_build_array(openpc.business_uuid(target_privacy_domain_id))
     OR proposal#>'{9,1,2}'=jsonb_build_array(openpc.business_uuid(target_privacy_domain_id)));
 IF NOT FOUND THEN RETURN false; END IF;
 maximum:=openpc.business_cbor(ceiling.scope_cbor);
 matched:=openpc.runtime_scope_within_ceiling(proposal->'8',maximum)
   AND openpc.runtime_scope_within_ceiling(proposal->'9',maximum);
 IF NOT matched THEN
  FOR grant_row IN SELECT value FROM jsonb_array_elements(
    coalesce(openpc.business_cbor(ceiling.admission_cbor)->'12','[]'::jsonb)) LOOP
   maximum:=maximum||jsonb_build_object('1','{"1":[],"2":[],"3":[],"4":[],"5":[],"6":[],"7":[]}'::jsonb,
     '2',(maximum->'2')||jsonb_build_object('3',grant_row->0,'7',grant_row->1,'6',grant_row->2));
   matched:=openpc.runtime_scope_within_ceiling(proposal->'8',maximum)
     AND openpc.runtime_scope_within_ceiling(proposal->'9',maximum);
   EXIT WHEN matched;
  END LOOP;
 END IF;
 IF NOT matched THEN RETURN false; END IF;
 IF NOT issued THEN
  RETURN openpc.runtime_ceiling_head(ceiling.ceiling_id,ceiling.admission_digest,
   ceiling.platform_context_id,ceiling.target_participant_id,ceiling.target_privacy_domain_id);
 END IF;
 -- Historical rows with the same live interval end can only belong to the
 -- same additive chain. Every edge preserves all prior permissions and expiry.
 RETURN openpc.runtime_ceiling_current(ceiling.admission_digest,ceiling.platform_context_id,
   ceiling.target_participant_id,ceiling.target_privacy_domain_id)
  AND EXISTS(SELECT 1 FROM control.platform_runtime_ceiling head
   WHERE head.platform_context_id=ceiling.platform_context_id AND head.platform_epoch=ceiling.platform_epoch
    AND head.target_participant_id=ceiling.target_participant_id AND head.target_privacy_domain_id=ceiling.target_privacy_domain_id
    AND head.valid_until=ceiling.valid_until AND openpc.runtime_ceiling_head(head.ceiling_id,
     head.admission_digest,head.platform_context_id,head.target_participant_id,head.target_privacy_domain_id));
END $$;
REVOKE ALL ON FUNCTION openpc.runtime_proposal_ceiling_bound(jsonb,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_proposal_ceiling_bound(jsonb,uuid,boolean)
 TO openpc_control_owner,openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;

CREATE OR REPLACE FUNCTION openpc.runtime_proposal_ceiling_current(proposal jsonb,p_target uuid)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT openpc.runtime_proposal_ceiling_bound(proposal,p_target,false);
$$;
CREATE OR REPLACE FUNCTION openpc.runtime_envelope_ceiling_current(p_envelope uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE envelope control.authority_envelope;
BEGIN
 SELECT * INTO envelope FROM control.authority_envelope WHERE authority_envelope_id=p_envelope
  AND participant_id=openpc.current_participant_id();
 IF NOT FOUND THEN RETURN false; END IF;
 IF envelope.representation='LEGACY' THEN RETURN true; END IF;
 IF envelope.representation<>'TYPED_V1' THEN RETURN false; END IF;
 RETURN openpc.runtime_proposal_ceiling_bound(openpc.business_cbor(envelope.semantic_cbor),envelope.participant_id,true);
END $$;
REVOKE ALL ON FUNCTION openpc.fact_producer_ceiling_facet_valid(jsonb,uuid,uuid),openpc.check_runtime_ceiling_receipt(control.audit_occurrence),openpc.guard_runtime_ceiling(),
 openpc.require_runtime_ceiling_receipt(),openpc.runtime_ceiling_current(bytea,uuid,uuid,uuid),openpc.runtime_envelope_ceiling_current(uuid),openpc.runtime_scope_within_ceiling(jsonb,jsonb),openpc.runtime_proposal_ceiling_current(jsonb,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.fact_producer_ceiling_facet_valid(jsonb,uuid,uuid),openpc.check_runtime_ceiling_receipt(control.audit_occurrence),openpc.guard_runtime_ceiling(),
 openpc.require_runtime_ceiling_receipt(),openpc.runtime_ceiling_current(bytea,uuid,uuid,uuid),openpc.runtime_envelope_ceiling_current(uuid),openpc.runtime_scope_within_ceiling(jsonb,jsonb),openpc.runtime_proposal_ceiling_current(jsonb,uuid)
 TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;
ALTER TABLE control.platform_runtime_ceiling FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.platform_runtime_ceiling FROM PUBLIC;
GRANT SELECT,INSERT ON control.platform_runtime_ceiling TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT SELECT ON control.platform_runtime_ceiling TO openpc_control_reader,openpc_control_worker;
`;
