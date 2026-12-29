-- Enrollment belongs to the existing offline bootstrap. The installer cannot
-- declare a readiness value or choose a producer during staging or commit.
RESET ROLE;
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_operations_publisher') THEN
  CREATE ROLE openpc_operations_publisher NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_operations_publisher'
            AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
 THEN RAISE EXCEPTION 'OPS_SOURCE_ROLE_INVALID'; END IF;
END $$;
GRANT USAGE ON SCHEMA openpc TO openpc_operations_publisher;
GRANT EXECUTE ON FUNCTION openpc.set_request_context(text,uuid,uuid,uuid,text,boolean)
 TO openpc_operations_publisher;
SET ROLE openpc_control_owner;

GRANT REFERENCES(participant_id,privacy_domain_id,environment_id) ON control.operations_installation TO openpc_control_owner;
GRANT REFERENCES(participant_id,privacy_domain_id,environment_id,generation_id) ON control.operations_generation TO openpc_control_owner;
CREATE TABLE IF NOT EXISTS control.operations_source_owner (
 participant_id uuid NOT NULL, privacy_domain_id uuid NOT NULL, environment_id text NOT NULL,
 requirement_id text NOT NULL, publisher oid NOT NULL, enrollment_id uuid NOT NULL DEFAULT uuidv7(),
 PRIMARY KEY(environment_id,requirement_id),
 CONSTRAINT operations_source_installation_fk FOREIGN KEY(participant_id,privacy_domain_id,environment_id)
 REFERENCES control.operations_installation(participant_id,privacy_domain_id,environment_id)
);
ALTER TABLE control.operations_source_owner ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.operations_source_owner FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scoped_source_owner ON control.operations_source_owner;
CREATE POLICY scoped_source_owner ON control.operations_source_owner
 TO openpc_control_owner,openpc_operations_qualification_bootstrap
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id));
REVOKE ALL ON control.operations_source_owner FROM PUBLIC,openpc_control_runtime,openpc_control_worker,openpc_control_reader;
GRANT SELECT,INSERT,DELETE ON control.operations_source_owner TO openpc_operations_qualification_bootstrap;
REVOKE INSERT,DELETE,TRUNCATE ON control.operations_source_owner FROM openpc_control_owner;
GRANT SELECT,UPDATE ON control.operations_source_owner TO openpc_control_owner;
DROP POLICY IF EXISTS source_owner_lock_only ON control.operations_source_owner;
CREATE POLICY source_owner_lock_only ON control.operations_source_owner AS RESTRICTIVE FOR UPDATE
 TO openpc_control_owner USING (true) WITH CHECK (false);

-- Immutable originals are identified by the digest of the complete owner
-- document. A generation lock serializes withdrawal, replacement and commit.
CREATE TABLE IF NOT EXISTS control.operations_source_record (
 participant_id uuid NOT NULL, privacy_domain_id uuid NOT NULL, environment_id text NOT NULL,
 generation_id uuid NOT NULL, requirement_id text NOT NULL, publisher oid NOT NULL,
 enrollment_id uuid NOT NULL, source_digest text NOT NULL, original jsonb NOT NULL, valid_until_ms bigint NOT NULL,
 withdrawn boolean NOT NULL DEFAULT false,
 PRIMARY KEY(environment_id,generation_id,requirement_id,source_digest),
 CONSTRAINT operations_source_generation_fk FOREIGN KEY(participant_id,privacy_domain_id,environment_id,generation_id)
 REFERENCES control.operations_generation(participant_id,privacy_domain_id,environment_id,generation_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS operations_one_live_source
 ON control.operations_source_record(environment_id,generation_id,requirement_id) WHERE NOT withdrawn;
ALTER TABLE control.operations_source_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.operations_source_record FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scoped_source_record ON control.operations_source_record;
CREATE POLICY scoped_source_record ON control.operations_source_record TO openpc_control_owner
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id));
REVOKE ALL ON control.operations_source_record FROM PUBLIC,openpc_control_runtime,openpc_control_worker,openpc_control_reader;
REVOKE REFERENCES(participant_id,privacy_domain_id,environment_id) ON control.operations_installation FROM openpc_control_owner;
REVOKE REFERENCES(participant_id,privacy_domain_id,environment_id,generation_id) ON control.operations_generation FROM openpc_control_owner;

-- Keep source history append-only except for a scoped withdrawal.
CREATE OR REPLACE FUNCTION openpc.guard_readiness_record()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' AND NEW.publisher=session_user::regrole AND NOT NEW.withdrawn
  AND NEW.source_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(NEW.original),'UTF8')),'hex')
  AND EXISTS(SELECT FROM control.operations_source_owner o WHERE o.publisher=NEW.publisher
   AND o.environment_id=NEW.environment_id AND o.requirement_id=NEW.requirement_id
   AND o.enrollment_id=NEW.enrollment_id)
 THEN RETURN NEW; END IF;
 IF TG_OP='UPDATE' AND NOT OLD.withdrawn AND NEW.withdrawn
   AND to_jsonb(NEW)-'withdrawn'=to_jsonb(OLD)-'withdrawn'
   AND EXISTS(SELECT FROM control.operations_source_owner o WHERE o.publisher=session_user::regrole
     AND o.environment_id=OLD.environment_id AND o.requirement_id=OLD.requirement_id)
 THEN RETURN NEW; END IF;
 RAISE EXCEPTION 'OPS_SOURCE_IMMUTABLE';
END $$;
REVOKE ALL ON FUNCTION openpc.guard_readiness_record() FROM PUBLIC;
DROP TRIGGER IF EXISTS readiness_record_guard ON control.operations_source_record;
CREATE TRIGGER readiness_record_guard BEFORE INSERT OR UPDATE OR DELETE ON control.operations_source_record
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_readiness_record();
REVOKE TRUNCATE,DELETE ON control.operations_source_record FROM openpc_control_owner;

CREATE OR REPLACE FUNCTION openpc.operations_source_current(env text,gen uuid,req text)
RETURNS control.operations_source_record LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT r.* FROM control.operations_source_record r
 JOIN control.operations_source_owner o USING(participant_id,privacy_domain_id,environment_id,requirement_id,publisher,enrollment_id)
 JOIN pg_roles p ON p.oid=r.publisher
 WHERE r.environment_id=env AND r.generation_id=gen AND r.requirement_id=req AND NOT r.withdrawn
 AND r.valid_until_ms>floor(extract(epoch from clock_timestamp())*1000)
 AND (req NOT LIKE '%_EFFECTIVE:%' OR EXISTS(
   SELECT FROM control.operations_source_record stage WHERE stage.environment_id=env AND stage.generation_id=gen
     AND stage.requirement_id=replace(req,'_EFFECTIVE:','_STAGED:') AND NOT stage.withdrawn
     AND stage.source_digest=r.original->>'stagedDigest'))
 AND p.rolcanlogin AND NOT (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole)
 AND pg_has_role(p.oid,'openpc_operations_publisher','MEMBER')
 AND NOT pg_has_role(p.oid,'openpc_control_owner','MEMBER')
 AND NOT pg_has_role(p.oid,'openpc_operations_qualification_owner','MEMBER')
 AND NOT pg_has_role(p.oid,'openpc_operations_qualification_bootstrap','MEMBER')
 FOR SHARE OF r,o
$$;
REVOKE ALL ON FUNCTION openpc.operations_source_current(text,uuid,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION openpc.publish_operations_source(env text,gen uuid,req text,document jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE g control.operations_generation; actor oid:=session_user::regrole; enrollment uuid;
 prior control.operations_source_record; digest text; now_ms bigint; expiry bigint; expected text;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'
    OR current_setting('transaction_isolation')<>'read committed'
    OR NOT pg_try_advisory_xact_lock(hashtextextended('operations-generation:'||env,0))
 THEN RAISE EXCEPTION 'OPS_SOURCE_CONTEXT'; END IF;
 SELECT * INTO STRICT g FROM control.operations_generation
 WHERE environment_id=env AND generation_id=gen AND state='STAGED' FOR SHARE;
 SELECT enrollment_id INTO enrollment FROM control.operations_source_owner WHERE environment_id=env
  AND requirement_id=req AND publisher=actor FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'OPS_SOURCE_UNAUTHORIZED'; END IF;
 SELECT * INTO prior FROM control.operations_source_record
 WHERE environment_id=env AND generation_id=gen AND requirement_id=req AND NOT withdrawn FOR UPDATE;
 IF document ? 'withdraw' THEN
  IF document IS DISTINCT FROM jsonb_build_object('withdraw',document->>'withdraw')
     OR NOT EXISTS(SELECT FROM control.operations_source_record WHERE environment_id=env AND generation_id=gen
       AND requirement_id=req AND source_digest=document->>'withdraw' AND publisher=actor)
  THEN RAISE EXCEPTION 'OPS_SOURCE_UNKNOWN'; END IF;
  UPDATE control.operations_source_record SET withdrawn=true WHERE environment_id=env AND generation_id=gen
   AND requirement_id=req AND source_digest=document->>'withdraw' AND publisher=actor;
  RETURN document->>'withdraw';
 END IF;
 now_ms:=floor(extract(epoch from clock_timestamp())*1000);
 expiry:=(document->>'validUntilMs')::bigint;
 IF document IS NULL OR jsonb_typeof(document)<>'object' OR octet_length(document::text)>8388608
   OR document->>'candidateDigest' IS DISTINCT FROM g.candidate_digest
   OR document->>'effectiveDigest' IS DISTINCT FROM g.candidate->'configuration'->'generation'->>'contentDigest'
   OR document->>'requirement' IS DISTINCT FROM req
   OR (document->>'observedAtMs')::bigint NOT BETWEEN 1 AND now_ms
   OR document->>'observedAtMs' IS NULL OR expiry IS NULL OR expiry<=now_ms
   OR expiry>9007199254740991 OR coalesce(document->>'sourceDigest','') !~ '^sha256:[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'OPS_SOURCE_INVALID'; END IF;
 IF req IN ('RETRY:EXECUTION','RETRY:REVIEW') THEN
  IF NOT (g.requirements ? 'QUALIFICATION:provider.read_retry_limit')
    OR jsonb_typeof(document->'record') IS DISTINCT FROM 'object'
    OR document->>'sourceDigest' IS DISTINCT FROM 'sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(document->'record'),'UTF8')),'hex')
  THEN RAISE EXCEPTION 'OPS_RETRY_SOURCE_INVALID'; END IF;
 ELSE
  IF NOT (g.requirements ? req) OR req='QUALIFICATION:provider.read_retry_limit'
    OR req !~ '^(QUALIFICATION|SECRET|CONSUMER_STAGED|CONSUMER_EFFECTIVE|UNIT_STAGED|UNIT_EFFECTIVE):'
    OR document-ARRAY['candidateDigest','effectiveDigest','requirement','observedAtMs','validUntilMs','sourceDigest','referenceDigest','stagedDigest']<>'{}'::jsonb
  THEN RAISE EXCEPTION 'OPS_SOURCE_REQUIREMENT'; END IF;
  IF req LIKE 'QUALIFICATION:%' THEN
   expected:=g.candidate->'configuration'->'qualificationInputBindings'->>split_part(req,':',2);
   IF expected IS NULL OR right(expected,72)<>'@'||(document->>'sourceDigest')
   THEN RAISE EXCEPTION 'OPS_SOURCE_QUALIFICATION'; END IF;
  END IF;
  IF req LIKE 'SECRET:%' THEN
   expected:=g.candidate->'configuration' #>> string_to_array(split_part(req,':',2),'.');
   IF expected IS NULL OR document->>'referenceDigest' IS DISTINCT FROM 'sha256:'||encode(sha256(convert_to(expected,'UTF8')),'hex')
   THEN RAISE EXCEPTION 'OPS_SOURCE_SECRET_BINDING'; END IF;
  END IF;
  IF req LIKE '%_EFFECTIVE:%' THEN
   expected:=(openpc.operations_source_current(env,gen,replace(req,'_EFFECTIVE:','_STAGED:'))).source_digest;
   IF expected IS NULL OR document->>'stagedDigest' IS DISTINCT FROM expected
   THEN RAISE EXCEPTION 'OPS_SOURCE_STAGE_REQUIRED'; END IF;
  END IF;
 END IF;
 digest:='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(document),'UTF8')),'hex');
 IF prior.source_digest IS DISTINCT FROM digest THEN
  IF EXISTS(SELECT FROM control.operations_source_record history WHERE history.environment_id=env
   AND history.generation_id=gen AND history.requirement_id=req
   AND (history.original->>'observedAtMs')::bigint >= (document->>'observedAtMs')::bigint)
  THEN RAISE EXCEPTION 'OPS_SOURCE_STALE'; END IF;
  IF prior.source_digest IS NOT NULL THEN
   UPDATE control.operations_source_record SET withdrawn=true WHERE environment_id=env
    AND generation_id=gen AND requirement_id=req AND NOT withdrawn;
  END IF;
  INSERT INTO control.operations_source_record(participant_id,privacy_domain_id,environment_id,
    generation_id,requirement_id,publisher,enrollment_id,source_digest,original,valid_until_ms)
  VALUES(g.participant_id,g.privacy_domain_id,env,gen,req,actor,enrollment,digest,document,expiry);
 END IF;
 IF (openpc.operations_source_current(env,gen,req)).source_digest IS DISTINCT FROM digest
 THEN RAISE EXCEPTION 'OPS_SOURCE_UNAUTHORIZED'; END IF;
 RETURN digest;
END $$;
REVOKE ALL ON FUNCTION openpc.publish_operations_source(text,uuid,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.publish_operations_source(text,uuid,text,jsonb) TO openpc_operations_publisher;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION openpc.read_provider_retry_probe_source(p_reference jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE p control.provider_profile; o control.provider_probe_observation; w control.configuration_work;
 e control.outbox_event; a control.mutation_evidence;
BEGIN
 PERFORM openpc.assert_request_context(true);
 -- Only the two existing owner roles have EXECUTE. A nested approval
 -- read retains the reader's session role inside the security definer.
 IF current_user<>'openpc_control_owner'
  OR (current_setting('role') NOT IN ('openpc_control_owner','openpc_operations_qualification_owner')
      AND NOT pg_has_role(session_user,'openpc_control_reader','MEMBER')
      AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname='openpc_explorer_identity'
        AND pg_has_role(session_user,oid,'MEMBER')))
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
 -- Only the two existing owner roles have EXECUTE. A nested approval
 -- read retains the reader's session role inside the security definer.
 IF current_user<>'openpc_control_owner'
  OR (current_setting('role') NOT IN ('openpc_control_owner','openpc_operations_qualification_owner')
      AND NOT pg_has_role(session_user,'openpc_control_reader','MEMBER')
      AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname='openpc_explorer_identity'
        AND pg_has_role(session_user,oid,'MEMBER')))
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
ALTER FUNCTION openpc.read_provider_retry_probe_source(jsonb) OWNER TO openpc_control_owner;
ALTER FUNCTION openpc.lock_provider_retry_probe_source(jsonb) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.read_provider_retry_probe_source(jsonb),openpc.lock_provider_retry_probe_source(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.read_provider_retry_probe_source(jsonb),openpc.lock_provider_retry_probe_source(jsonb)
 TO openpc_control_owner,openpc_operations_qualification_owner;
--> statement-breakpoint
-- Signed input and receipt are checked by the existing qualification owner.
-- Recover the separate execution and review originals under its database locks.
CREATE OR REPLACE FUNCTION openpc.operations_provider_retry_evidence_current(
 env text,gen uuid,input_digest text,receipt_digest text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE run control.operations_source_record; review control.operations_source_record;
 execution jsonb; decision jsonb; payload bytea; original jsonb; claims jsonb; doc jsonb;
 probe jsonb; signer record; now_ms bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'
  OR current_setting('transaction_isolation')<>'read committed'
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('operations-generation:'||env,0))
 THEN RAISE EXCEPTION 'OPS_PROVIDER_RETRY_UNQUALIFIED'; END IF;
 run:=openpc.operations_source_current(env,gen,'RETRY:EXECUTION');
 review:=openpc.operations_source_current(env,gen,'RETRY:REVIEW');
 IF run.publisher IS NULL OR review.publisher IS NULL OR run.publisher=review.publisher
  OR pg_has_role(run.publisher,review.publisher,'MEMBER') OR pg_has_role(review.publisher,run.publisher,'MEMBER')
 THEN RAISE EXCEPTION 'OPS_PROVIDER_RETRY_INDEPENDENCE'; END IF;
 execution:=run.original->'record';
 decision:=review.original->'record';
 doc:=execution->'receiptDocument';
 payload:=decode(execution->>'inputPayloadHex','hex');
 original:=openpc.business_cbor(payload);
 claims:=openpc.provider_retry_claims('input',payload,decode(execution->>'inputCoseHex','hex'),
   'sha256:'||(original->'18'->>'bytes'));
 IF claims IS NULL OR claims->>'environmentId' IS DISTINCT FROM env
  OR claims->>'methodClass' IS DISTINCT FROM 'RETRY_SAFE_READ'
  OR input_digest IS DISTINCT FROM 'sha256:'||encode(sha256(payload),'hex')
  OR receipt_digest IS DISTINCT FROM 'sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(doc),'UTF8')),'hex')
  OR execution->>'subjectArtifactDigest' IS DISTINCT FROM claims->>'subjectArtifactDigest'
  OR execution->>'buildDigest' IS DISTINCT FROM claims->>'buildDigest'
  OR execution->>'sourceTreeDigest' IS DISTINCT FROM claims->>'sourceTreeDigest'
  OR execution->'normalizedResults' IS DISTINCT FROM doc->'normalizedResults'
  OR decision->>'executionDigest' IS DISTINCT FROM run.source_digest
  OR decision->>'receiptDigest' IS DISTINCT FROM receipt_digest
  OR decision->'reviewerAttestation' IS DISTINCT FROM doc->'reviewerAttestation'
  OR (review.original->>'observedAtMs')::bigint < (run.original->>'observedAtMs')::bigint
  OR coalesce(execution->>'rawEvidenceHex','') !~ '^([0-9a-f]{2})+$'
  OR doc->>'rawEvidenceDigest' IS DISTINCT FROM encode(sha256(decode(execution->>'rawEvidenceHex','hex')),'hex')
  OR execution->'methodProfile'->>'method' IS DISTINCT FROM claims->>'method'
  OR claims->>'methodProfileDigest' IS DISTINCT FROM 'sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(execution->'methodProfile'),'UTF8')),'hex')
  OR execution->'methodProfile'->>'artifactDigest' IS DISTINCT FROM execution->'probe'->>'artifactDigest'
  OR execution->'methodProfile'->>'providerProfileId' IS DISTINCT FROM execution->'probe'->>'providerProfileId'
 THEN RAISE EXCEPTION 'OPS_PROVIDER_RETRY_SOURCE_CHANGED'; END IF;
 probe:=openpc.lock_provider_retry_probe_source(execution->'probe');
 IF probe->'history'->>'workState' IS DISTINCT FROM 'COMPLETED'
  OR probe->'history'->>'validUntilMs' IS NULL
  OR (probe->'history'->>'validUntilMs')::bigint<run.valid_until_ms
 THEN RAISE EXCEPTION 'OPS_PROVIDER_RETRY_PROBE_EXPIRED'; END IF;
 FOR signer IN SELECT * FROM (VALUES
  (execution->>'inputProofId',claims->>'issuerKeyId',claims->>'issuerEpoch','pc.cose.operations-qualification-input.v1'),
  (execution->>'receiptProofId',doc->>'signerKeyId',doc->>'keyEpoch','pc.cose.operations-qualification-executed-receipt.v1')
 ) AS issuers(attempt,key_id,epoch,purpose)
 LOOP
  PERFORM 1 FROM control.qualification_key_installation k
   JOIN control.qualification_key_attempt a USING(installation_id,participant_id,privacy_domain_id)
   JOIN control.qualification_key_observation o USING(attempt_id,participant_id,privacy_domain_id)
   WHERE a.attempt_id=signer.attempt::uuid AND k.environment_id=env AND k.state='ACTIVE'
    AND a.state='DISPATCHED' AND a.request->>'method'='PROVE'
    AND a.request->>'keyId'=signer.key_id AND a.request->>'keyEpoch'=signer.epoch
    AND a.request->>'purpose'=signer.purpose AND a.request->>'authorityId'=claims->>'authorityId'
    AND o.observation->>'outcome'='OBSERVED' AND length(o.observation->>'proofHex')>0
    AND o.observation->'descriptor'->>'custody'='EXTERNAL_PROVIDER'
    AND o.observation->'descriptor'->>'state'='ACTIVE'
    AND o.observation->'descriptor'->>'publicKeySpkiHex'=k.pins->>'publicKeySpkiHex'
    AND NOT EXISTS (
      SELECT FROM unnest(ARRAY['participantId','privacyDomainId','environmentId','authorityId',
       'rootEpoch','keyId','keyEpoch','purpose','providerId','reference','version']) field
      WHERE o.observation->'descriptor'->field IS DISTINCT FROM a.request->field)
    AND (o.observation->>'observedAtMs')::bigint >= (a.request->>'issuedAtMs')::bigint
    AND (o.observation->>'observedAtMs')::bigint < (a.request->>'deadlineAtMs')::bigint
    AND (o.observation->>'observedAtMs')::bigint >= (o.observation->'descriptor'->>'validFromMs')::bigint
    AND (o.observation->'descriptor'->>'validUntilMs')::bigint>=run.valid_until_ms
    AND (k.pins->>'validUntilMs')::bigint>=run.valid_until_ms
    AND (o.observation->>'observedAtMs')::bigint<=(run.original->>'observedAtMs')::bigint
   FOR SHARE OF k,a,o NOWAIT;
  IF NOT FOUND THEN RAISE EXCEPTION 'OPS_PROVIDER_RETRY_CUSTODY'; END IF;
 END LOOP;
 now_ms:=floor(extract(epoch from clock_timestamp())*1000);
 IF now_ms>=least(run.valid_until_ms,review.valid_until_ms)
 THEN RAISE EXCEPTION 'OPS_PROVIDER_RETRY_SOURCE_EXPIRED'; END IF;
 RETURN jsonb_build_object('input',claims,'receiptDocument',doc);
END $$;
REVOKE ALL ON FUNCTION openpc.operations_provider_retry_evidence_current(text,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.operations_provider_retry_evidence_current(text,uuid,text,text)
 TO openpc_control_owner,openpc_operations_qualification_owner;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION openpc.operations_explorer_cohort_source(p_environment text,p_generation uuid)
RETURNS TABLE(deployment_digest text,valid_until_ms bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT signed.site->'explorerCohort'->>'deploymentDigest',
        (signed.claims->>'12')::bigint
 FROM control.operations_generation g
 CROSS JOIN LATERAL (
   SELECT convert_from(decode(g.candidate->'source'->>'siteHex','hex'),'UTF8')::jsonb site,
          openpc.business_cbor(decode(g.candidate->'source'->>'payloadHex','hex')) claims
 ) signed
 WHERE g.environment_id=p_environment AND g.generation_id=p_generation
   AND g.state='STAGED'
   AND openpc.operations_generation_source_authenticated(p_environment,p_generation)
   AND g.requirements ? 'FEATURE:privacyExplorerIntegration'
   AND signed.site->'features'->'privacyExplorerIntegration'='true'::jsonb
   AND g.candidate->'configuration'->'features'->'privacyExplorerIntegration'='true'::jsonb
   AND signed.site->'explorerCohort'=jsonb_build_object(
     'deploymentDigest',signed.site->'explorerCohort'->>'deploymentDigest')
   AND signed.site->'explorerCohort'->>'deploymentDigest' ~ '^sha256:[0-9a-f]{64}$'
   AND (signed.claims->>'11')::bigint<=floor(extract(epoch from clock_timestamp())*1000)
   AND (signed.claims->>'12')::bigint>floor(extract(epoch from clock_timestamp())*1000);
$$;
REVOKE ALL ON FUNCTION openpc.operations_explorer_cohort_source(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.operations_explorer_cohort_source(text,uuid) TO openpc_control_owner;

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
     AND flag.value='true'::jsonb AND flag.key<>'privacyExplorerIntegration'
 ) THEN '["FEATURE_COHORT_VERIFICATION_UNBOUND"]'::jsonb
 ELSE coalesce(jsonb_agg(requirement ORDER BY requirement),'[]'::jsonb) END
 FROM control.operations_generation g CROSS JOIN LATERAL jsonb_array_elements_text(g.requirements) requirement
 WHERE g.environment_id=p_environment AND g.generation_id=p_generation
 AND CASE WHEN requirement='SOURCE:C17_AUTHENTICATION'
 THEN NOT openpc.operations_generation_source_authenticated(p_environment,p_generation)
 WHEN requirement='FEATURE:privacyExplorerIntegration'
 THEN NOT EXISTS(SELECT 1 FROM openpc.operations_explorer_cohort_source(p_environment,p_generation))
 WHEN requirement='QUALIFICATION:provider.read_retry_limit'
 THEN CASE WHEN (openpc.operations_source_current(p_environment,p_generation,'RETRY:EXECUTION')).source_digest IS NULL
   OR (openpc.operations_source_current(p_environment,p_generation,'RETRY:REVIEW')).source_digest IS NULL
  THEN true ELSE NOT coalesce(openpc.operations_provider_retry_qualification_bound(p_environment,p_generation),false) END
 ELSE (openpc.operations_source_current(p_environment,p_generation,requirement)).source_digest IS NULL END;
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION openpc.explorer_cohort_deadline(p_environment text,p_digest text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog AS $$
DECLARE approved bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'
 OR p_environment!~'^[a-z][a-z0-9-]{2,31}$' OR p_digest!~'^sha256:[0-9a-f]{64}$'
 OR current_setting('transaction_isolation')<>'read committed'
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('operations-generation:'||p_environment,0))
 THEN RETURN NULL; END IF;
 WITH head AS (
  SELECT generation_id,effective_digest FROM control.operations_generation_commit
  WHERE environment_id=p_environment
    AND openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  ORDER BY sequence DESC LIMIT 1
 )
 SELECT least(source.valid_until_ms,bindings.valid_until_ms,retry.valid_until_ms,authority.valid_until_ms) INTO approved
 FROM head
 JOIN control.operations_installation i ON i.environment_id=p_environment AND i.state='ACTIVE'
   AND openpc.matches_participant(i.participant_id) AND openpc.matches_privacy(i.privacy_domain_id)
 JOIN control.operations_generation g ON g.environment_id=i.environment_id
   AND g.generation_id=head.generation_id AND g.participant_id=i.participant_id AND g.privacy_domain_id=i.privacy_domain_id
 CROSS JOIN LATERAL openpc.operations_explorer_cohort_source(p_environment,head.generation_id) source
 CROSS JOIN LATERAL (
  SELECT min(b.valid_until_ms) AS valid_until_ms
  FROM control.operations_source_record b
  WHERE b.environment_id=g.environment_id AND b.generation_id=g.generation_id
    AND b.participant_id=g.participant_id AND b.privacy_domain_id=g.privacy_domain_id
    AND NOT b.withdrawn
    AND (g.requirements ? b.requirement_id OR b.requirement_id IN ('RETRY:EXECUTION','RETRY:REVIEW'))
 ) bindings
 -- The retry receipt expires within its input validity. The current
 -- qualification state is already capped by its issuing root.
 JOIN control.operations_provider_retry_qualification retry
   ON retry.environment_id=g.environment_id AND retry.generation_id=g.generation_id
   AND retry.participant_id=g.participant_id AND retry.privacy_domain_id=g.privacy_domain_id
 CROSS JOIN LATERAL (
  SELECT state.valid_until_ms FROM control.operations_qualification_state state
  WHERE state.environment_id=retry.environment_id AND state.authority_id=retry.authority_id
    AND state.participant_id=retry.participant_id AND state.privacy_domain_id=retry.privacy_domain_id
  ORDER BY state.sequence DESC LIMIT 1
 ) authority
 WHERE g.candidate->'configuration'->'generation'->>'contentDigest'=head.effective_digest
   AND openpc.operations_generation_missing(p_environment,head.generation_id)='[]'::jsonb
   AND source.deployment_digest=p_digest;
 RETURN approved;
END $$;
ALTER FUNCTION openpc.explorer_cohort_deadline(text,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.explorer_cohort_deadline(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.explorer_cohort_deadline(text,text) TO openpc_control_reader,openpc_control_owner;
