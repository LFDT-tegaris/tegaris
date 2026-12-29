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
