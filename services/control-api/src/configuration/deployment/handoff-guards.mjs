/** Structural/atomic persistence fence. Fleet signs and verifies the native V1
 * envelope; the target independently verifies it before live authorization. */
export const deploymentHandoffGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.deployment_handoff_claims_v1_json(claims jsonb)
RETURNS text LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path=pg_catalog AS $$
 WITH fields(key,ordinal) AS (VALUES
  ('command_id',1),('attempt_id',2),('reservation_binding_digest',3),('publication_digest',4),
  ('candidate_digest',5),('authorization_evidence_digest',6),('workload_peer_binding_digest',7),
  ('identity_vector_digest',8),('handoff_at_ms',9),('expires_at_ms',10))
 SELECT CASE WHEN jsonb_typeof(claims)='object'
  AND claims ?& ARRAY(SELECT key FROM fields)
  AND NOT EXISTS(SELECT 1 FROM jsonb_object_keys(claims) key
   WHERE key<>'predecessor_command_id' AND key NOT IN (SELECT key FROM fields))
  AND NOT EXISTS(SELECT 1 FROM fields WHERE ordinal<=8 AND jsonb_typeof(claims->key) IS DISTINCT FROM 'string')
  AND NOT EXISTS(SELECT 1 FROM fields WHERE ordinal BETWEEN 3 AND 8
   AND NOT coalesce((claims->>key)~'^[0-9a-f]{64}$',false))
  AND (claims->>'command_id')~'^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  AND (claims->>'attempt_id')~'^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  AND jsonb_typeof(claims->'handoff_at_ms')='number' AND jsonb_typeof(claims->'expires_at_ms')='number'
  AND (claims->>'handoff_at_ms')~'^[1-9][0-9]{0,15}$' AND (claims->>'expires_at_ms')~'^[1-9][0-9]{0,15}$'
  AND (NOT claims ? 'predecessor_command_id' OR
   (jsonb_typeof(claims->'predecessor_command_id')='string' AND
    (claims->>'predecessor_command_id')~'^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'))
 THEN '{'||CASE WHEN claims ? 'predecessor_command_id'
  THEN '"predecessor_command_id":'||openpc.signing_canonical_json(claims->'predecessor_command_id')||',' ELSE '' END||
  (SELECT string_agg(to_jsonb(key)::text||':'||openpc.signing_canonical_json(claims->key),',' ORDER BY ordinal) FROM fields)||'}'
 ELSE NULL END
$$;
REVOKE ALL ON FUNCTION openpc.deployment_handoff_claims_v1_json(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.deployment_handoff_claims_v1_json(jsonb) TO openpc_control_worker;

CREATE OR REPLACE FUNCTION openpc.guard_deployment_handoff_envelope()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE reservation control.deployment_address_reservation%ROWTYPE; envelope jsonb; claims jsonb; intent control.deployment_intent%ROWTYPE; candidate control.mutation_candidate%ROWTYPE; evidence control.mutation_evidence%ROWTYPE; body jsonb;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
 PERFORM openpc.lock_deployment_command(NEW.command_id);
 SELECT * INTO STRICT reservation FROM control.deployment_address_reservation WHERE attempt_id=NEW.attempt_id AND command_id=NEW.command_id
  AND participant_id=NEW.participant_id AND privacy_domain_id=NEW.privacy_domain_id FOR UPDATE;
 SELECT * INTO STRICT intent FROM control.deployment_intent WHERE participant_id=NEW.participant_id AND privacy_domain_id=NEW.privacy_domain_id AND preparation_digest=reservation.prepared_record_digest;
 SELECT * INTO STRICT candidate FROM control.mutation_candidate WHERE participant_id=NEW.participant_id AND privacy_domain_id=NEW.privacy_domain_id AND consumed_operation_id=NEW.command_id AND resource_id=NEW.attempt_id AND catalog_operation_id='CFG-OP-SUBMIT-DEPLOYMENT' AND state='CONSUMED';
 SELECT * INTO STRICT evidence FROM control.mutation_evidence WHERE participant_id=NEW.participant_id AND privacy_domain_id=NEW.privacy_domain_id AND operation_id=NEW.command_id AND aggregate_id=NEW.attempt_id AND candidate_digest=candidate.candidate_digest;
 envelope:=convert_from(NEW.signed_bytes,'UTF8')::jsonb; claims:=envelope->'claims';
 -- V1 PurposeSigner hashes the declared Rust struct order. Sorting these keys
 -- changes its signed preimage; preserve all existing V1 signatures and bytes.
 IF openpc.deployment_handoff_claims_v1_json(claims) IS NULL OR
  envelope->>'claims_digest' IS DISTINCT FROM encode(sha256(convert_to(openpc.deployment_handoff_claims_v1_json(claims),'UTF8')),'hex')
 THEN RAISE EXCEPTION 'PC-DATA-6004' USING DETAIL='deployment_handoff:claims_v1_preimage'; END IF;
 body:=jsonb_build_object('requestId',NEW.command_id::text,'deploymentPolicyId',convert_from(intent.publication_bytes,'UTF8')::jsonb->>'deploymentPolicyId','preparationBytes','0x'||encode(intent.preparation_bytes,'hex'),'signedTransaction',candidate.candidate_document->>'signedTransaction','handoff',envelope);
 IF reservation.state<>'HANDOFF' OR reservation.expires_at<=clock_timestamp()
  OR jsonb_typeof(claims) IS DISTINCT FROM 'object'
  OR NOT claims ?& ARRAY['command_id','attempt_id','reservation_binding_digest','publication_digest','candidate_digest','authorization_evidence_digest','workload_peer_binding_digest','identity_vector_digest','handoff_at_ms','expires_at_ms']
  OR EXISTS(SELECT 1 FROM jsonb_object_keys(envelope) key WHERE key<>ALL(ARRAY['purpose','claims','claims_digest','signature_p1363_hex']))
  OR NOT coalesce((claims->>'expires_at_ms')~'^[1-9][0-9]{0,15}$',false)
  OR NOT coalesce((claims->>'reservation_binding_digest')~'^[0-9a-f]{64}$',false)
  OR NOT coalesce((claims->>'identity_vector_digest')~'^[0-9a-f]{64}$',false)
  OR NOT coalesce((claims->>'workload_peer_binding_digest')~'^[0-9a-f]{64}$',false)
  OR envelope->>'purpose' IS DISTINCT FROM 'openpc:deployment-address-handoff:v1'
  OR convert_from(NEW.signed_bytes,'UTF8') IS DISTINCT FROM openpc.signing_canonical_json(envelope)
  OR NOT coalesce((envelope->>'signature_p1363_hex')~'^[0-9a-f]{128}$',false)
  OR claims->>'command_id' IS DISTINCT FROM NEW.command_id::text OR claims->>'attempt_id' IS DISTINCT FROM NEW.attempt_id::text
  OR claims->>'candidate_digest' IS DISTINCT FROM encode(candidate.candidate_digest,'hex')
  OR claims->>'authorization_evidence_digest' IS DISTINCT FROM encode(evidence.evidence_digest,'hex')
  OR claims->>'publication_digest' IS DISTINCT FROM encode(sha256(intent.publication_bytes),'hex')
  OR claims->>'predecessor_command_id' IS DISTINCT FROM reservation.predecessor_command_id::text
  OR (claims->>'handoff_at_ms')::numeric IS DISTINCT FROM floor(extract(epoch from reservation.handoff_at)*1000)
  OR (claims->>'expires_at_ms')::numeric<=floor(extract(epoch from clock_timestamp())*1000)
  OR (claims->>'expires_at_ms')::numeric>floor(extract(epoch from reservation.expires_at)*1000)
  OR NEW.body_source_digest IS DISTINCT FROM 'sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(body),'UTF8')),'hex')
 THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION openpc.guard_deployment_handoff_envelope() FROM PUBLIC;
DROP TRIGGER IF EXISTS deployment_handoff_envelope_guard ON control.deployment_handoff_envelope;
CREATE TRIGGER deployment_handoff_envelope_guard BEFORE INSERT OR UPDATE OR DELETE ON control.deployment_handoff_envelope FOR EACH ROW EXECUTE FUNCTION openpc.guard_deployment_handoff_envelope();

CREATE OR REPLACE FUNCTION openpc.require_deployment_handoff_envelope()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF OLD.state='RESERVED' AND NEW.state='HANDOFF' AND NOT EXISTS(SELECT 1 FROM control.deployment_handoff_envelope e
  WHERE e.attempt_id=NEW.attempt_id AND e.command_id=NEW.command_id AND e.participant_id=NEW.participant_id AND e.privacy_domain_id=NEW.privacy_domain_id)
 THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION openpc.require_deployment_handoff_envelope() FROM PUBLIC;
DROP TRIGGER IF EXISTS deployment_handoff_envelope_required ON control.deployment_address_reservation;
CREATE CONSTRAINT TRIGGER deployment_handoff_envelope_required AFTER UPDATE ON control.deployment_address_reservation DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_deployment_handoff_envelope();
REVOKE ALL ON control.deployment_handoff_envelope FROM PUBLIC,openpc_control_runtime,openpc_control_reader,openpc_configuration_runtime;
GRANT SELECT,INSERT ON control.deployment_handoff_envelope TO openpc_control_worker;
GRANT SELECT ON control.deployment_handoff_envelope TO openpc_control_runtime,openpc_control_reader;
`;
