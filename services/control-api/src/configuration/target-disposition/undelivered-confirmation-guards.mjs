// Historical proof for a successor withdrawal. This never authorizes serving.
export const undeliveredConfirmationRecoverySql = `
CREATE OR REPLACE FUNCTION openpc.runtime_undelivered_confirmation_recoverable(
 target uuid,wanted_revision bigint,wanted_digest text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE
 pid uuid:=openpc.current_participant_id(); privacy uuid:=openpc.current_privacy_domain_id();
 h control.runtime_target_disposition_admission; p control.runtime_target_disposition_admission;
 gap control.runtime_target_disposition_admission; d control.runtime_target_disposition_delivery;
 w control.configuration_work; anchor bigint; prior_digest text; prior_revision bigint;
BEGIN
 PERFORM openpc.assert_runtime_target_disposition_owner();
 PERFORM openpc.assert_request_context(true);
 IF coalesce(openpc.current_action_intent_id(),'') NOT IN ('ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1',
   'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1')
 THEN RETURN false; END IF;
 -- Resolve the exact rows first. Joining all admissions, receipts and
 -- observations under row security multiplied the work for each old activation.
 SELECT (a.binding->>'previous_revision')::bigint INTO anchor
 FROM control.runtime_target_disposition_admission a
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
  AND a.revision=wanted_revision AND a.admission_digest=wanted_digest
  AND (a.binding->>'action'='ConfirmActivation' OR a.binding->'cause'->>'kind'='UndeliveredConfirmationRecovery');
 IF anchor IS NULL OR anchor<1 OR anchor>=wanted_revision OR EXISTS(
  SELECT 1 FROM control.runtime_target_disposition_delivery sent
   WHERE sent.participant_id=pid AND sent.privacy_domain_id=privacy AND sent.runtime_target_id=target
    AND sent.revision>anchor AND sent.revision<=wanted_revision)
 OR EXISTS(SELECT 1 FROM control.runtime_target_disposition_admission later
   WHERE later.participant_id=pid AND later.privacy_domain_id=privacy AND later.runtime_target_id=target
    AND later.revision>wanted_revision+1) THEN RETURN false; END IF;
 SELECT * INTO p FROM control.runtime_target_disposition_admission a
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target AND a.revision=anchor;
 SELECT * INTO d FROM control.runtime_target_disposition_delivery sent
 WHERE sent.participant_id=pid AND sent.privacy_domain_id=privacy AND sent.runtime_target_id=target AND sent.revision=anchor;
 IF NOT EXISTS(SELECT 1 FROM control.runtime_target_disposition_acknowledgement k
  WHERE k.participant_id=pid AND k.privacy_domain_id=privacy AND k.runtime_target_id=target
   AND k.delivery_digest=d.delivery_digest AND k.claims->>'installed_state'='NewUseDenied')
 THEN RETURN false; END IF;
 SELECT * INTO h FROM control.runtime_target_disposition_admission a
 WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target AND a.revision=anchor+1;
 SELECT * INTO w FROM control.configuration_work work
 WHERE work.participant_id=pid AND work.privacy_domain_id=privacy AND work.runtime_target_id=target
  AND work.configuration_work_id=(h.binding->'source'->>'original_work_id')::uuid;
 IF (h.binding->>'action'='ConfirmActivation' AND h.restoration_proof IS NULL
  AND h.binding->'cause'=jsonb_build_object('kind','Activation','work_id',w.configuration_work_id::text,
   'operation_id',w.operation_id::text,'execution_attempt_id',w.execution_attempt_id::text)
  AND w.work_kind='RUNTIME_ACTIVATION' AND w.state='COMPLETED' AND w.result_event_id IS NOT NULL
  AND w.execution_started_at IS NOT NULL AND w.completed_at IS NOT NULL
  AND w.policy_generation_digest='sha256:'||(h.activation_proof->>'policyGenerationDigest')
  -- A fenced historical settlement is terminal even before capsule expiry.
  -- The successor can only withdraw, never issue the missing confirmation.
  AND (w.last_error_code='PC-RUNTIME-3002' OR
   (h.activation_proof->>'capsuleValidUntilNs')::numeric<=extract(epoch from clock_timestamp())*1000000000)
  AND p.revision=h.revision-1 AND p.binding->>'action'='Withdraw'
  AND p.binding->'cause'->>'kind' IN ('Activation','UnsignedWithdrawalRecovery','UndeliveredConfirmationRecovery')
  AND p.binding->'cause'->>'work_id'=w.configuration_work_id::text
  AND p.binding->'cause'->>'operation_id'=w.operation_id::text
  AND p.binding->'target'=h.binding->'target'
  AND h.binding->'previous_revision'=to_jsonb(p.revision)
  AND 'sha256:'||(h.binding->>'previous_delivery_digest')=d.delivery_digest
  AND EXISTS(SELECT 1 FROM control.runtime_activation_observation o
   WHERE o.participant_id=pid AND o.privacy_domain_id=privacy AND o.runtime_target_id=target
    AND o.configuration_work_id=w.configuration_work_id AND o.operation_id=w.operation_id
    AND o.execution_attempt_id=w.execution_attempt_id AND o.runtime_configuration_generation_id=w.runtime_configuration_generation_id
    AND o.generation_digest=w.generation_digest AND o.xds_version_digest=w.xds_version_digest
    AND o.activation_receipt_digest=w.result_receipt_digest
    AND o.capsule_digest='sha256:'||(h.binding->'source'->>'capsule_digest')
    AND o.capsule_digest='sha256:'||(h.activation_proof->>'capsuleDigest'))) IS NOT TRUE
 THEN RETURN false; END IF;
 -- A previous denial attempt can be skipped only if its owner terminated
 -- before execution and it links the same confirmation to the same denial.
 prior_revision:=anchor+1; prior_digest:=h.admission_digest;
 FOR gap IN SELECT a.* FROM control.runtime_target_disposition_admission a
  WHERE a.participant_id=pid AND a.privacy_domain_id=privacy AND a.runtime_target_id=target
   AND a.revision>anchor+1 AND a.revision<=wanted_revision ORDER BY a.revision
 LOOP
  IF (gap.revision=prior_revision+1 AND gap.binding->>'action'='Withdraw'
   AND gap.binding->'cause'->>'kind'='UndeliveredConfirmationRecovery'
   AND gap.binding->'cause'->'abandoned_revision'=to_jsonb(prior_revision)
   AND 'sha256:'||(gap.binding->'cause'->>'abandoned_admission_digest')=prior_digest
   AND gap.binding->'previous_revision'=to_jsonb(anchor)
   AND gap.binding->'previous_delivery_digest'=h.binding->'previous_delivery_digest'
   AND gap.binding->'target'=h.binding->'target' AND gap.binding->'source'=h.binding->'source'
   AND gap.activation_proof IS NULL AND gap.restoration_proof IS NULL
   AND EXISTS(SELECT 1 FROM control.configuration_work failed
    WHERE failed.participant_id=pid AND failed.privacy_domain_id=privacy AND failed.runtime_target_id=target
     AND failed.configuration_work_id=(gap.binding->'cause'->>'work_id')::uuid
     AND failed.operation_id::text=gap.binding->'cause'->>'operation_id'
     AND failed.work_kind='RUNTIME_ACTIVATION' AND failed.state='FAILED' AND failed.completed_at IS NOT NULL
     AND failed.predecessor_digest='sha256:'||(h.binding->'source'->>'capsule_digest')
     AND failed.execution_started_at IS NULL AND failed.execution_attempt_id IS NULL
     AND failed.lease_owner IS NULL AND failed.lease_until IS NULL AND failed.result_event_id IS NOT NULL
     AND NOT EXISTS(SELECT 1 FROM control.runtime_activation_observation o
       WHERE o.configuration_work_id=failed.configuration_work_id))) IS NOT TRUE
  THEN RETURN false; END IF;
  prior_revision:=gap.revision; prior_digest:=gap.admission_digest;
 END LOOP;
 RETURN prior_revision=wanted_revision AND prior_digest=wanted_digest;
END $$;
ALTER FUNCTION openpc.runtime_undelivered_confirmation_recoverable(uuid,bigint,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.runtime_undelivered_confirmation_recoverable(uuid,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_undelivered_confirmation_recoverable(uuid,bigint,text) TO openpc_control_worker,openpc_control_runtime;
`;
