/** A governed credential successor changes identity, never policy intent.
 * Withdrawal is denial-only; restoration separately requires a fresh native
 * installed-data attestation and the exact acknowledged withdrawal. */
export const credentialWithdrawalSql = `
CREATE OR REPLACE FUNCTION openpc.begin_runtime_target_credential_withdrawal(
 target uuid,certificate text,wanted_previous bigint)
RETURNS TABLE(binding jsonb,admission_digest text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE pid uuid; privacy uuid; authority record; principal uuid;
 head control.runtime_target_disposition_admission; delivery control.runtime_target_disposition_delivery;
 transition jsonb; identity jsonb; material jsonb; digest text;
BEGIN
 PERFORM openpc.assert_runtime_target_disposition_owner();
 SELECT * INTO STRICT authority FROM openpc.lock_runtime_discovery_authority(target,certificate);
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 IF wanted_previous IS NULL OR wanted_previous<1
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('module-admission:'||pid::text||':'||privacy::text,0))
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('openpc-policy-generations:'||pid::text||':'||privacy::text,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||pid::text,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('runtime-target-disposition:'||pid::text||':'||privacy::text||':'||target::text,0))
 THEN RAISE EXCEPTION 'PC-DATA-6007'; END IF;
 SELECT * INTO STRICT head FROM control.runtime_target_disposition_admission a
  WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target ORDER BY a.revision DESC LIMIT 1;
 IF head.revision<>wanted_previous OR head.binding->>'action' NOT IN ('ConfirmActivation','Restore')
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-HEAD'; END IF;
 -- Renewal never competes with a new policy activation or root withdrawal.
 PERFORM 1 FROM control.runtime_target t
  WHERE t.participant_id=pid AND t.privacy_domain_id=privacy AND t.runtime_target_id=target
   AND t.state='ACTIVE_MATCHED' AND t.active_generation_digest=t.desired_generation_digest
   AND NOT EXISTS(SELECT 1 FROM control.configuration_work w WHERE w.participant_id=pid
    AND w.privacy_domain_id=privacy AND w.runtime_target_id=target AND w.work_kind='RUNTIME_ACTIVATION'
    AND w.state IN ('PENDING','LEASED','RECONCILING'))
   AND NOT EXISTS(SELECT 1 FROM control.platform_scope_replacement r WHERE r.participant_id=pid
    AND r.privacy_domain_id=privacy AND r.state='WITHDRAWING') FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-SUPERSEDED'; END IF;

 SELECT * INTO STRICT delivery FROM control.runtime_target_disposition_delivery d
  WHERE d.participant_id=pid AND d.privacy_domain_id=privacy AND d.runtime_target_id=target AND d.revision=head.revision;
 IF NOT EXISTS(SELECT 1 FROM control.runtime_target_disposition_acknowledgement a
  WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target AND a.delivery_digest=delivery.delivery_digest)
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-ACK-PENDING'; END IF;
 transition:=openpc.runtime_discovery_credential_transition(target,certificate,head.binding->'source',head.binding->'target');
 IF transition->'predecessor' IS DISTINCT FROM head.binding->'target' OR transition->>'operationId' IS NULL
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-SUCCESSOR'; END IF;
 SELECT c.principal_id INTO STRICT principal FROM control.credential c WHERE c.participant_id=pid AND c.credential_id=authority.credential_id;
 identity:=jsonb_build_object('participant_id',pid::text,'privacy_domain_id',privacy::text,
  'target_id',target::text,'credential_id',authority.credential_id::text,'principal_id',principal::text,
  'credential_epoch',authority.credential_epoch,'principal_epoch',authority.principal_epoch,
  'certificate_digest',substring(certificate from 8));
 material:=jsonb_build_object('version',1,'action','Withdraw','revision',head.revision+1,
  'previous_revision',head.revision,'previous_delivery_digest',substring(delivery.delivery_digest from 8),
  'target',identity,'source',head.binding->'source','cause',jsonb_build_object('kind','Dependency','owner','Workload',
   'resource_id',authority.credential_id::text,'operation_id',transition->>'operationId','revision',authority.credential_epoch));
 digest:='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(material),'UTF8')),'hex');
 INSERT INTO control.runtime_target_disposition_admission(participant_id,privacy_domain_id,runtime_target_id,revision,binding,admission_digest)
 VALUES(pid,privacy,target,head.revision+1,material,digest);
 RETURN QUERY SELECT material,digest;
END $$;
ALTER FUNCTION openpc.begin_runtime_target_credential_withdrawal(uuid,text,bigint) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.begin_runtime_target_credential_withdrawal(uuid,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.begin_runtime_target_credential_withdrawal(uuid,text,bigint) TO openpc_control_worker;
`;

/** Native current-data validation is separate from old admission proof bytes.
 * This proof is transaction-bound and authenticated by the existing private
 * per-login native bridge. It cannot be supplied by a browser or RPC caller. */
export const credentialCurrentProofSql = `
CREATE OR REPLACE FUNCTION openpc.check_runtime_target_credential_proof(
 domain text,wire bytea,nonce bytea,mac bytea)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE secret bytea; expected bytea; different integer:=0; proof jsonb; target uuid; authority record;
 identity jsonb; principal uuid; pid uuid; privacy uuid;
BEGIN
 PERFORM openpc.assert_runtime_target_disposition_owner();
 IF domain IS NULL OR domain NOT IN ('RESTORE','ISSUANCE') OR wire IS NULL OR octet_length(wire) NOT BETWEEN 1 AND 16384
  OR nonce IS NULL OR octet_length(nonce)<>32 OR mac IS NULL OR octet_length(mac)<>32
 THEN RAISE EXCEPTION 'PC-AUTH-0005'; END IF;
 SELECT verifier_secret INTO STRICT secret FROM control.runtime_target_disposition_key WHERE database_role=session_user;
 expected:=public.hmac(convert_to('OPENPC_TARGET_CREDENTIAL_'||domain||'_V1','UTF8')||sha256(wire)||nonce,secret,'sha256');
 FOR i IN 0..31 LOOP different:=different | (get_byte(expected,i) # get_byte(mac,i)); END LOOP;
 IF different<>0 THEN RAISE EXCEPTION 'PC-AUTH-0005'; END IF;
 proof:=convert_from(wire,'UTF8')::jsonb;
 IF proof->>'transactionId' IS DISTINCT FROM pg_current_xact_id()::text
  OR proof->>'version' IS DISTINCT FROM '1' OR proof->>'targetId' IS NULL
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-PROOF'; END IF;
 target:=(proof->>'targetId')::uuid;
 identity:=proof->'target';
 SELECT * INTO STRICT authority FROM openpc.lock_runtime_discovery_authority(target,'sha256:'||(identity->>'certificate_digest'));
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 SELECT c.principal_id INTO STRICT principal FROM control.credential c
  WHERE c.participant_id=pid AND c.credential_id=authority.credential_id;
 IF identity IS DISTINCT FROM jsonb_build_object('participant_id',pid::text,'privacy_domain_id',privacy::text,
  'target_id',target::text,'credential_id',authority.credential_id::text,'principal_id',principal::text,
  'credential_epoch',authority.credential_epoch,'principal_epoch',authority.principal_epoch,
  'certificate_digest',identity->>'certificate_digest')
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-IDENTITY'; END IF;
 PERFORM openpc.lock_runtime_target_current_sources(target,proof->'source',proof,'REFRESH');
 IF NOT EXISTS(SELECT 1 FROM control.runtime_target t
  WHERE t.participant_id=pid AND t.privacy_domain_id=privacy AND t.runtime_target_id=target
   AND t.state='ACTIVE_MATCHED' AND t.active_generation_digest=t.desired_generation_digest
   AND t.active_generation_digest='sha256:'||(proof->>'capsuleDigest')
   AND (EXISTS(SELECT 1 FROM control.runtime_data_refresh_observation r
    WHERE r.participant_id=pid AND r.privacy_domain_id=privacy AND r.runtime_target_id=target
     AND r.capsule_digest=t.active_generation_digest AND r.xds_version_digest=t.xds_version_digest
     AND r.source_proof->'source'=proof->'source'
     AND r.identity_manifest_digest=decode(proof->>'identityManifestDigest','hex')
     AND r.capsule_valid_until_ns>extract(epoch from clock_timestamp())*1000000000)
    OR EXISTS(SELECT 1 FROM control.runtime_activation_observation o
     WHERE o.participant_id=pid AND o.privacy_domain_id=privacy AND o.runtime_target_id=target
      AND o.capsule_digest=t.active_generation_digest AND o.xds_version_digest=t.xds_version_digest
      AND o.configuration_work_id::text=proof->'source'->>'original_work_id'
      AND o.capsule_digest='sha256:'||(proof->'source'->>'capsule_digest'))))
  OR EXISTS(SELECT 1 FROM control.configuration_work w WHERE w.participant_id=pid AND w.privacy_domain_id=privacy
   AND w.runtime_target_id=target AND w.work_kind='RUNTIME_ACTIVATION' AND w.state IN('PENDING','LEASED','RECONCILING'))
  OR EXISTS(SELECT 1 FROM control.platform_scope_replacement r WHERE r.participant_id=pid
   AND r.privacy_domain_id=privacy AND r.state='WITHDRAWING')
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-SUPERSEDED'; END IF;
 RETURN proof;
END $$;
ALTER FUNCTION openpc.check_runtime_target_credential_proof(text,bytea,bytea,bytea) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.check_runtime_target_credential_proof(text,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.check_runtime_target_credential_proof(text,bytea,bytea,bytea) TO openpc_control_worker;
`;

/** Re-read the exact renewal head and its authenticated predecessor. This
 * cannot admit or sign, and a newer owner's head always wins. */
export const credentialHeadSql = `
CREATE OR REPLACE FUNCTION openpc.lock_runtime_target_credential_head(
 target uuid,wanted_revision bigint,wanted_digest text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE pid uuid; privacy uuid; head control.runtime_target_disposition_admission;
 withdrawal control.runtime_target_disposition_admission; previous control.runtime_target_disposition_admission;
 root control.runtime_target_disposition_admission;
 transition jsonb; identity jsonb; authority record;
BEGIN
 PERFORM openpc.assert_runtime_target_disposition_owner();
 PERFORM openpc.assert_request_context(true);
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('module-admission:'||pid::text||':'||privacy::text,0))
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('openpc-policy-generations:'||pid::text||':'||privacy::text,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||pid::text,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('runtime-target-disposition:'||pid::text||':'||privacy::text||':'||target::text,0))
 THEN RAISE EXCEPTION 'PC-DATA-6007'; END IF;
 SELECT * INTO STRICT head FROM control.runtime_target_disposition_admission a
  WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target ORDER BY a.revision DESC LIMIT 1;
 IF head.revision IS DISTINCT FROM wanted_revision OR head.admission_digest IS DISTINCT FROM wanted_digest
  OR head.binding->>'action' IS NULL OR head.binding->>'action' NOT IN ('Withdraw','Restore')
  OR head.binding->'cause'->>'kind' IS DISTINCT FROM 'Dependency'
  OR head.binding->'cause'->>'owner' IS DISTINCT FROM 'Workload'
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-HEAD'; END IF;
 identity:=head.binding->'target';
 SELECT * INTO STRICT authority FROM openpc.lock_runtime_discovery_authority(target,'sha256:'||(identity->>'certificate_digest'));
 IF identity->>'credential_id' IS DISTINCT FROM authority.credential_id::text
  OR identity->'credential_epoch' IS DISTINCT FROM to_jsonb(authority.credential_epoch)
  OR identity->'principal_epoch' IS DISTINCT FROM to_jsonb(authority.principal_epoch)
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-IDENTITY'; END IF;
 IF head.binding->>'action'='Withdraw' THEN withdrawal:=head;
 ELSE
  SELECT a.* INTO STRICT withdrawal FROM control.runtime_target_disposition_admission a
   JOIN control.runtime_target_disposition_delivery d USING(participant_id,privacy_domain_id,runtime_target_id,revision)
   WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
    AND a.revision=(head.binding->>'previous_revision')::bigint
    AND d.delivery_digest='sha256:'||(head.binding->>'previous_delivery_digest')
    AND EXISTS(SELECT 1 FROM control.runtime_target_disposition_acknowledgement k
      WHERE k.participant_id=pid AND k.privacy_domain_id=privacy AND k.runtime_target_id=target AND k.delivery_digest=d.delivery_digest);
 END IF;
 IF withdrawal.binding->>'action' IS DISTINCT FROM 'Withdraw'
  OR withdrawal.binding->'target' IS DISTINCT FROM identity
  OR withdrawal.binding->'source' IS DISTINCT FROM head.binding->'source'
  OR withdrawal.binding->'cause' IS DISTINCT FROM head.binding->'cause'
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-PREDECESSOR'; END IF;
 SELECT a.* INTO STRICT root FROM control.runtime_target_disposition_admission a
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
  AND a.binding->'target'=identity
  AND a.binding->'cause'->>'operation_id'=head.binding->'cause'->>'operation_id'
  AND a.binding->'cause'->>'kind'='Dependency' AND a.binding->'cause'->>'owner'='Workload'
 ORDER BY a.revision LIMIT 1;
 IF root.binding->>'action' IS DISTINCT FROM 'Withdraw'
  OR root.binding->'source' IS DISTINCT FROM head.binding->'source'
  OR root.binding->'cause' ? 'undelivered_admissions'
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-PREDECESSOR'; END IF;
 SELECT a.* INTO STRICT previous FROM control.runtime_target_disposition_admission a
 JOIN control.runtime_target_disposition_delivery d USING(participant_id,privacy_domain_id,runtime_target_id,revision)
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
  AND a.revision=(root.binding->>'previous_revision')::bigint
  AND d.delivery_digest='sha256:'||(root.binding->>'previous_delivery_digest')
  AND EXISTS(SELECT 1 FROM control.runtime_target_disposition_acknowledgement k
   WHERE k.participant_id=pid AND k.privacy_domain_id=privacy AND k.runtime_target_id=target AND k.delivery_digest=d.delivery_digest);
 IF previous.binding->>'action' IS NULL OR previous.binding->>'action' NOT IN ('ConfirmActivation','Restore')
  OR previous.binding->'source' IS DISTINCT FROM head.binding->'source'
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-PREDECESSOR'; END IF;
 transition:=openpc.runtime_discovery_credential_transition(target,'sha256:'||(identity->>'certificate_digest'),
  head.binding->'source',previous.binding->'target');
 IF transition->'predecessor' IS DISTINCT FROM previous.binding->'target'
  OR transition->>'operationId' IS NULL
  OR ((head.binding->'cause')-'undelivered_admissions') IS DISTINCT FROM jsonb_build_object('kind','Dependency','owner','Workload',
    'resource_id',authority.credential_id::text,'operation_id',transition->>'operationId','revision',authority.credential_epoch)
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-SUCCESSOR'; END IF;
 IF withdrawal.binding->'cause' ? 'undelivered_admissions' THEN
  IF withdrawal.binding->'cause'->'undelivered_admissions' IS DISTINCT FROM
   openpc.runtime_target_credential_undelivered(target,
    (withdrawal.binding->>'previous_revision')::bigint,withdrawal.revision::bigint-1,withdrawal.binding)
  THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-RECOVERY'; END IF;
 END IF;
 RETURN head.binding;
END $$;
ALTER FUNCTION openpc.lock_runtime_target_credential_head(uuid,bigint,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_runtime_target_credential_head(uuid,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_runtime_target_credential_head(uuid,bigint,text) TO openpc_control_worker;
`;

export const credentialRestoreSql = `
CREATE OR REPLACE FUNCTION openpc.begin_runtime_target_credential_restore(wire bytea,nonce bytea,mac bytea)
RETURNS TABLE(binding jsonb,admission_digest text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE proof jsonb; head jsonb; target uuid; pid uuid; privacy uuid;
 delivery control.runtime_target_disposition_delivery; material jsonb; digest text;
BEGIN
 proof:=openpc.check_runtime_target_credential_proof('RESTORE',wire,nonce,mac);
 target:=(proof->>'targetId')::uuid;
 head:=openpc.lock_runtime_target_credential_head(target,(proof->>'dispositionRevision')::bigint,proof->>'admissionDigest');
 IF head->>'action' IS DISTINCT FROM 'Withdraw' OR head->'source' IS DISTINCT FROM proof->'source'
  OR head->'target' IS DISTINCT FROM proof->'target'
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-PROOF'; END IF;
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 SELECT * INTO STRICT delivery FROM control.runtime_target_disposition_delivery d
  WHERE d.participant_id=pid AND d.privacy_domain_id=privacy AND d.runtime_target_id=target
   AND d.revision=(head->>'revision')::bigint
   AND EXISTS(SELECT 1 FROM control.runtime_target_disposition_acknowledgement a
    WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target AND a.delivery_digest=d.delivery_digest);
 material:=head||jsonb_build_object('action','Restore','revision',(head->>'revision')::bigint+1,
  'previous_revision',(head->>'revision')::bigint,'previous_delivery_digest',substring(delivery.delivery_digest from 8));
 digest:='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(
  jsonb_build_object('binding',material,'restorationProof',proof)),'UTF8')),'hex');
 INSERT INTO control.runtime_target_disposition_admission(participant_id,privacy_domain_id,runtime_target_id,revision,binding,restoration_proof,admission_digest)
 VALUES(pid,privacy,target,(head->>'revision')::bigint+1,material,proof,digest);
 RETURN QUERY SELECT material,digest;
END $$;
ALTER FUNCTION openpc.begin_runtime_target_credential_restore(bytea,bytea,bytea) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.begin_runtime_target_credential_restore(bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.begin_runtime_target_credential_restore(bytea,bytea,bytea) TO openpc_control_worker;
`;

/** Derive exact immutable gaps, never accept caller-provided recovery history. */
export const credentialRecoverySql = `
CREATE OR REPLACE FUNCTION openpc.runtime_target_credential_undelivered(
 target uuid,anchor_revision bigint,last_revision bigint,expected jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE pid uuid; privacy uuid; refs jsonb; total bigint;
BEGIN
 PERFORM openpc.assert_runtime_target_disposition_owner();
 PERFORM openpc.assert_request_context(true);
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 IF anchor_revision IS NULL OR last_revision IS NULL OR anchor_revision<1 OR last_revision<=anchor_revision
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-RECOVERY'; END IF;
 SELECT count(*),jsonb_agg(jsonb_build_object('revision',a.revision,
  'admission_digest',substring(a.admission_digest from 8)) ORDER BY a.revision)
 INTO total,refs FROM control.runtime_target_disposition_admission a
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
  AND a.revision>anchor_revision AND a.revision<=last_revision
  AND a.binding->>'action' IN ('Withdraw','Restore')
  AND a.binding->'target'=expected->'target' AND a.binding->'source'=expected->'source'
  AND ((a.binding->'cause')-'undelivered_admissions')=((expected->'cause')-'undelivered_admissions')
  AND a.binding->'cause'->>'kind'='Dependency' AND a.binding->'cause'->>'owner'='Workload'
  AND NOT EXISTS(SELECT 1 FROM control.runtime_target_disposition_delivery d
   WHERE d.participant_id=pid AND d.privacy_domain_id=privacy AND d.runtime_target_id=target AND d.revision=a.revision);
 IF total<>last_revision-anchor_revision THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-RECOVERY'; END IF;
 RETURN refs;
END $$;
ALTER FUNCTION openpc.runtime_target_credential_undelivered(uuid,bigint,bigint,jsonb) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.runtime_target_credential_undelivered(uuid,bigint,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_target_credential_undelivered(uuid,bigint,bigint,jsonb) TO openpc_control_worker;

CREATE OR REPLACE FUNCTION openpc.begin_runtime_target_credential_recovery(
 target uuid,certificate text,wanted_revision bigint,wanted_digest text)
RETURNS TABLE(binding jsonb,admission_digest text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE head jsonb; anchor control.runtime_target_disposition_admission; delivery control.runtime_target_disposition_delivery;
 pid uuid; privacy uuid; material jsonb; refs jsonb; digest text;
BEGIN
 head:=openpc.lock_runtime_target_credential_head(target,wanted_revision,wanted_digest);
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 IF head->'target'->>'certificate_digest' IS DISTINCT FROM substring(certificate from 8)
  OR EXISTS(SELECT 1 FROM control.runtime_target_disposition_delivery d WHERE d.participant_id=pid
   AND d.privacy_domain_id=privacy AND d.runtime_target_id=target AND d.revision=wanted_revision)
  OR EXISTS(SELECT 1 FROM control.configuration_work w WHERE w.participant_id=pid AND w.privacy_domain_id=privacy
   AND w.runtime_target_id=target AND w.work_kind='RUNTIME_ACTIVATION' AND w.state IN ('PENDING','LEASED','RECONCILING'))
  OR EXISTS(SELECT 1 FROM control.platform_scope_replacement r WHERE r.participant_id=pid
   AND r.privacy_domain_id=privacy AND r.state='WITHDRAWING')
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-SUPERSEDED'; END IF;
 SELECT a.* INTO anchor
 FROM control.runtime_target_disposition_admission a
 JOIN control.runtime_target_disposition_delivery d USING(participant_id,privacy_domain_id,runtime_target_id,revision)
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
  AND a.revision<wanted_revision ORDER BY a.revision DESC LIMIT 1;
 SELECT d.* INTO STRICT delivery FROM control.runtime_target_disposition_delivery d
 WHERE d.participant_id=pid AND d.privacy_domain_id=privacy AND d.runtime_target_id=target AND d.revision=anchor.revision;
 IF anchor.revision IS NULL OR anchor.binding->'source' IS DISTINCT FROM head->'source'
  OR NOT EXISTS(SELECT 1 FROM control.runtime_target_disposition_acknowledgement k
   WHERE k.participant_id=pid AND k.privacy_domain_id=privacy AND k.runtime_target_id=target AND k.delivery_digest=delivery.delivery_digest)
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-ACK-PENDING'; END IF;
 refs:=openpc.runtime_target_credential_undelivered(target,anchor.revision::bigint,wanted_revision,head);
 material:=head||jsonb_build_object('action','Withdraw','revision',wanted_revision+1,
  'previous_revision',anchor.revision,'previous_delivery_digest',substring(delivery.delivery_digest from 8),
  'cause',(head->'cause')||jsonb_build_object('undelivered_admissions',refs));
 -- Preserve the existing bounded wire protocol; never silently truncate history.
 IF octet_length(openpc.signing_canonical_json(jsonb_build_object(
  'purpose','openpc:target-disposition-delivery:v1',
  'claims',material||jsonb_build_object('committed_admission_digest',repeat('0',64)),
  'claims_digest',repeat('0',64),'signature_p1363_hex',repeat('0',128))))>16384
 THEN RAISE EXCEPTION 'TARGET-DISPOSITION-CREDENTIAL-RECOVERY-SIZE'; END IF;
 digest:='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(material),'UTF8')),'hex');
 INSERT INTO control.runtime_target_disposition_admission(participant_id,privacy_domain_id,runtime_target_id,revision,binding,admission_digest)
 VALUES(pid,privacy,target,wanted_revision+1,material,digest);
 RETURN QUERY SELECT material,digest;
END $$;
ALTER FUNCTION openpc.begin_runtime_target_credential_recovery(uuid,text,bigint,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.begin_runtime_target_credential_recovery(uuid,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.begin_runtime_target_credential_recovery(uuid,text,bigint,text) TO openpc_control_worker;
`;
