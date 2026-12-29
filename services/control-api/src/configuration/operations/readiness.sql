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
