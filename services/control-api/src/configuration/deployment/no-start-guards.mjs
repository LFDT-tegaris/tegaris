/** Structural persistence fence. The existing worker and readback independently
 * authenticate the native signature and reconstruct the original signed intent.
 * This function grants no authority and never synthesizes a journal outcome. */
export const deploymentNoStartGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.validate_deployment_no_start(result control.deployment_result)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE reservation control.deployment_address_reservation%ROWTYPE; envelope jsonb; claims jsonb; expected jsonb; original control.deployment_handoff_envelope%ROWTYPE; intent control.deployment_intent%ROWTYPE; original_envelope jsonb; typed_original text;
BEGIN
 PERFORM openpc.assert_request_context(true);
 PERFORM openpc.lock_deployment_command(result.command_id);
 IF NOT openpc.matches_participant(result.participant_id) OR NOT openpc.matches_privacy(result.privacy_domain_id) THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
 SELECT * INTO STRICT reservation FROM control.deployment_address_reservation WHERE command_id=result.command_id AND participant_id=result.participant_id AND privacy_domain_id=result.privacy_domain_id FOR UPDATE;
 SELECT * INTO STRICT original FROM control.deployment_handoff_envelope WHERE command_id=result.command_id AND attempt_id=reservation.attempt_id AND participant_id=result.participant_id AND privacy_domain_id=result.privacy_domain_id;
 SELECT * INTO STRICT intent FROM control.deployment_intent WHERE preparation_digest=reservation.prepared_record_digest AND intent_digest=reservation.intent_digest AND participant_id=result.participant_id AND privacy_domain_id=result.privacy_domain_id;
 envelope:=convert_from(result.signed_bytes,'UTF8')::jsonb; claims:=envelope->'claims';
 -- The retained Fleet row is sorted-object JSON; the purpose-separated native
 -- proof binds its typed envelope identity. Preserve both original byte sets
 -- and the V1 signed claims order, using the existing closed claims renderer.
 original_envelope:=convert_from(original.signed_bytes,'UTF8')::jsonb;
 typed_original:='{"purpose":'||openpc.signing_canonical_json(original_envelope->'purpose')||
  ',"claims":'||openpc.deployment_handoff_claims_v1_json(original_envelope->'claims')||
  ',"claims_digest":'||openpc.signing_canonical_json(original_envelope->'claims_digest')||
  ',"signature_p1363_hex":'||openpc.signing_canonical_json(original_envelope->'signature_p1363_hex')||'}';
 expected:=jsonb_build_object('targetRuntimeId',intent.runtime_target_id::text,
  'owner',jsonb_build_object('participant_id',result.participant_id::text,'privacy_domain_id',result.privacy_domain_id::text,'actor_principal_id',intent.execution_principal_id::text,'workload_id',intent.execution_workload_id),
  'commandId',result.command_id::text,'attemptId',reservation.attempt_id::text,
  'intentDigest',substring(reservation.intent_digest from 8),'preparationDigest',substring(reservation.prepared_record_digest from 8),
  'chainId',reservation.chain_id,'genesisDigest',substring(reservation.genesis_digest from 8),'transactionHash',reservation.transaction_hash);
 IF reservation.state<>'HANDOFF' OR reservation.predecessor_command_id IS NOT NULL
  OR EXISTS(SELECT 1 FROM control.deployment_address_reservation WHERE predecessor_command_id=result.command_id)
  OR EXISTS(SELECT 1 FROM control.deployment_result prior WHERE prior.command_id=result.command_id)
  OR envelope->>'purpose' IS DISTINCT FROM 'openpc:deployment-no-start-closure:v1'
  OR claims->>'schema' IS DISTINCT FROM 'PC-DEPLOYMENT-NO-START-CLOSURE-1'
  OR claims->>'reason' IS DISTINCT FROM 'EXPIRED_HANDOFF_NOT_STARTED'
  OR claims->'binding' IS DISTINCT FROM expected
  OR typed_original IS NULL
  OR original.envelope_digest IS DISTINCT FROM 'sha256:'||encode(sha256(original.signed_bytes),'hex')
  OR claims->>'handoffDigest' IS DISTINCT FROM encode(sha256(convert_to(typed_original,'UTF8')),'hex')
  OR NOT coalesce(claims->>'journalSequence' ~ '^[1-9][0-9]{0,19}$',false)
  OR (claims->>'journalSequence')::numeric IS DISTINCT FROM result.sequence
  OR NOT coalesce(claims->>'journalPredecessorDigest' ~ '^[0-9a-f]{64}$',false)
  OR NOT coalesce(claims->>'hardDeadlineMs' ~ '^[1-9][0-9]{0,15}$',false)
  OR NOT coalesce(claims->>'observedAtMs' ~ '^[1-9][0-9]{0,15}$',false)
  OR claims->>'hardDeadlineMs' IS DISTINCT FROM convert_from(original.signed_bytes,'UTF8')::jsonb->'claims'->>'expires_at_ms'
  OR (claims->>'observedAtMs')::numeric<(claims->>'hardDeadlineMs')::numeric
  OR (claims->>'observedAtMs')::numeric>floor(extract(epoch from clock_timestamp())*1000)+5000
  OR NOT coalesce(envelope->>'signature_p1363_hex' ~ '^[0-9a-f]{128}$',false)
  OR NOT coalesce(envelope->>'claims_digest' ~ '^[0-9a-f]{64}$',false)
  OR EXISTS(SELECT 1 FROM jsonb_object_keys(envelope) key WHERE key<>ALL(ARRAY['purpose','claims','claims_digest','signature_p1363_hex']))
  OR NOT claims ?& ARRAY['schema','binding','handoffDigest','hardDeadlineMs','observedAtMs','journalSequence','journalPredecessorDigest','reason']
  OR EXISTS(SELECT 1 FROM jsonb_object_keys(claims) key WHERE key<>ALL(ARRAY['schema','binding','handoffDigest','hardDeadlineMs','observedAtMs','journalSequence','journalPredecessorDigest','reason']))
 THEN RAISE EXCEPTION 'PC-DATA-6004' USING DETAIL='deployment_no_start:original_binding'; END IF;
END $$;
REVOKE ALL ON FUNCTION openpc.validate_deployment_no_start(control.deployment_result) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.validate_deployment_no_start(control.deployment_result) TO openpc_control_worker;
`;
