import { runtimeRetryRefreshSourceSql } from './runtime-retry-source-guards.mjs';

// Content identity remains stable across attempts. Only a proved terminal
// no-execution failure may release it for a separately governed generation.
export const runtimeGenerationRetryGuardsSql = `
${runtimeRetryRefreshSourceSql}
-- Both native terminal producers are accepted exactly: ordinary failure and
-- positive unstarted deselection. Preserve original signed bytes and reject
-- arbitrary extra fields/reasons; this shape check grants no serving authority.
-- This typed assertion checks only the supplied terminal-result shape. It
-- neither reads nor grants current execution/admission authority. The trigger
-- below obtains real rows under locks and separately closes all effect/evidence
-- dependencies; detached caller values can never bypass those owners.
CREATE OR REPLACE FUNCTION openpc.runtime_generation_retry_failure_payload(
 prior control.runtime_configuration_generation, work control.configuration_work)
RETURNS bytea LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE payload bytea;
BEGIN
 PERFORM openpc.assert_request_context(false);
 IF prior.runtime_configuration_generation_id IS NULL OR work.configuration_work_id IS NULL
  OR prior.runtime_target_id IS NULL OR prior.generation_digest IS NULL
  OR prior.participant_id IS DISTINCT FROM openpc.current_participant_id()
  OR prior.privacy_domain_id IS DISTINCT FROM openpc.current_privacy_domain_id()
  OR prior.state IS DISTINCT FROM 'FAILED' OR prior.activated_at IS NOT NULL
  OR (prior.cigl_profile_selection IS NOT NULL AND openpc.current_action_intent_id()<>'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1')
  OR work.participant_id IS DISTINCT FROM prior.participant_id
  OR work.privacy_domain_id IS DISTINCT FROM prior.privacy_domain_id
  OR work.runtime_configuration_generation_id IS DISTINCT FROM prior.runtime_configuration_generation_id
  OR work.operation_id IS NULL OR work.last_error_code IS NULL
  OR work.state IS DISTINCT FROM 'FAILED' OR work.work_kind IS DISTINCT FROM 'RUNTIME_ACTIVATION'
  OR work.runtime_target_id IS DISTINCT FROM prior.runtime_target_id OR work.resource_id IS DISTINCT FROM prior.runtime_target_id
  OR work.generation_digest IS DISTINCT FROM prior.generation_digest
  OR work.predecessor_digest IS DISTINCT FROM prior.predecessor_digest
  OR ((work.execution_started_at IS NOT NULL OR work.execution_attempt_id IS NOT NULL) AND (
    prior.cigl_profile_selection IS NULL OR work.execution_started_at IS NULL OR work.execution_attempt_id IS NULL
    OR work.result_receipt->'custodyObservation'->>'effect' IS DISTINCT FROM 'NO_EFFECT'
    OR work.result_receipt->'custodyObservation'->>'executionAttemptId' IS DISTINCT FROM work.execution_attempt_id::text
    OR work.result_receipt->'custodyObservation'->>'capsuleId' IS DISTINCT FROM prior.runtime_configuration_generation_id::text
    OR work.result_receipt->'custodyObservation'->>'predecessorCapsuleDigest' IS DISTINCT FROM work.predecessor_digest))
  OR work.lease_owner IS NOT NULL OR work.lease_until IS NOT NULL OR work.reconcile_after IS NOT NULL
  OR work.completed_at IS NULL OR work.result_event_id IS NULL
  OR work.result_receipt IS DISTINCT FROM (jsonb_build_object('errorCode',work.last_error_code,
    'resourceId',work.resource_id::text,'terminal',true,'workKind','RUNTIME_ACTIVATION') || CASE
         WHEN work.execution_attempt_id IS NOT NULL
         THEN jsonb_build_object('custodyObservation',work.result_receipt->'custodyObservation')
         WHEN work.last_error_code='PC-DATA-6007'
          AND work.result_receipt->>'reason'='original_configuration_deselected_before_execution'
         THEN jsonb_build_object('reason','original_configuration_deselected_before_execution')
         ELSE '{}'::jsonb END)
 THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
 payload:=convert_to(openpc.signing_canonical_json(work.result_receipt),'UTF8');
 IF work.result_receipt_digest IS DISTINCT FROM 'sha256:'||encode(sha256(payload),'hex')
 THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
 RETURN payload;
END $$;
REVOKE ALL ON FUNCTION openpc.runtime_generation_retry_failure_payload(control.runtime_configuration_generation,control.configuration_work) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_generation_retry_failure_payload(control.runtime_configuration_generation,control.configuration_work) TO openpc_control_runtime;

CREATE OR REPLACE FUNCTION openpc.guard_runtime_generation_retry()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE prior control.runtime_configuration_generation; work control.configuration_work;
 target control.runtime_target; payload bytea;
 recovery_head control.runtime_target_disposition_admission; recovery_floor bigint;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.runtime_configuration_generation g
  WHERE g.runtime_target_id=NEW.runtime_target_id AND g.generation_digest=NEW.generation_digest
   AND g.predecessor_digest IS NOT DISTINCT FROM NEW.predecessor_digest AND g.state='FAILED')
 THEN RETURN NEW; END IF;
 PERFORM openpc.assert_request_context(true);
 IF NEW.participant_id IS DISTINCT FROM openpc.current_participant_id()
  OR NEW.privacy_domain_id IS DISTINCT FROM openpc.current_privacy_domain_id()
  OR openpc.current_action_intent_id() NOT IN
    ('ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1','ACT-POLICY_ACTIVATE_RELEASE-V1','ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1')
  OR current_setting('transaction_isolation')<>'serializable'
  OR NEW.state<>'ACTIVATING' OR NEW.revision<>1 OR NEW.activated_at IS NOT NULL
  OR (openpc.current_action_intent_id()='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1' AND NEW.cigl_profile_selection IS NULL)
  OR (openpc.current_action_intent_id()<>'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1' AND NEW.cigl_profile_selection IS NOT NULL)
 THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
 -- Reentrant with the shared BEFORE STATEMENT reference fence. Never reverse-wait.
 IF NOT pg_try_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||NEW.participant_id::text,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('runtime-target-disposition:'||NEW.participant_id::text||':'||NEW.privacy_domain_id::text||':'||NEW.runtime_target_id::text,0))
 THEN RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='PC-DATA-6007'; END IF;
 SELECT * INTO STRICT target FROM control.runtime_target t
  WHERE t.participant_id=NEW.participant_id AND t.privacy_domain_id=NEW.privacy_domain_id
   AND t.runtime_target_id=NEW.runtime_target_id FOR UPDATE NOWAIT;
 -- Public activation still checks current discovery and expected revision;
 -- this guard only proves the old attempt cannot have dispatched an effect.
 IF target.state<>'FAILED' OR target.active_generation_digest IS DISTINCT FROM NEW.predecessor_digest
 THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
 -- A recovery withdrawal can itself fail before first issue. Only the exact
 -- undelivered chain on this predecessor can account for that admission.
 -- Keep the ordinary signed failure, no execution and no observation checks.
 IF openpc.current_action_intent_id()='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1' THEN
  SELECT * INTO recovery_head FROM control.runtime_target_disposition_admission a
   WHERE a.participant_id=NEW.participant_id AND a.privacy_domain_id=NEW.privacy_domain_id
    AND a.runtime_target_id=NEW.runtime_target_id ORDER BY a.revision DESC LIMIT 1;
  IF recovery_head.binding->'cause'->>'kind'='UndeliveredConfirmationRecovery'
    AND recovery_head.binding->'source'->>'capsule_digest'=substring(NEW.predecessor_digest from 8)
    AND openpc.runtime_undelivered_confirmation_recoverable(NEW.runtime_target_id,recovery_head.revision::bigint,recovery_head.admission_digest)
  THEN recovery_floor:=(recovery_head.binding->>'previous_revision')::bigint; END IF;
 END IF;
 IF openpc.current_action_intent_id()='ACT-POLICY_ACTIVATE_RELEASE-V1' AND
  (NEW.policy_generation_digest IS NULL OR NOT EXISTS (
    SELECT 1 FROM control.policy_activation_occurrence occurrence
    JOIN control.policy_activation_occurrence_target cohort
      ON cohort.activation_occurrence_id=occurrence.activation_occurrence_id
     AND cohort.participant_id=occurrence.participant_id
     AND cohort.privacy_domain_id=occurrence.privacy_domain_id
    WHERE occurrence.participant_id=NEW.participant_id
      AND occurrence.privacy_domain_id=NEW.privacy_domain_id
      AND occurrence.state='REQUESTED'
      AND cohort.runtime_target_id=NEW.runtime_target_id
      AND cohort.phase='FORWARD' AND cohort.state='REQUESTED'
      AND cohort.configuration_work_id IS NULL
      AND ((cohort.expected_target_revision=target.revision
      AND cohort.expected_predecessor_digest IS NOT DISTINCT FROM target.active_generation_digest) or exists(select 1 from openpc.runtime_capsule_activation_source(cohort.runtime_target_id,cohort.expected_predecessor_digest) reviewed
       join openpc.runtime_capsule_activation_source(cohort.runtime_target_id,target.active_generation_digest) actual
        using(original_work_id,base_capsule_digest)))
      AND NEW.policy_generation_digest='sha256:'||encode(occurrence.target_generation_digest,'hex')
  )) THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
 FOR prior IN SELECT g.* FROM control.runtime_configuration_generation g
  WHERE g.runtime_target_id=NEW.runtime_target_id AND g.generation_digest=NEW.generation_digest
   AND g.predecessor_digest IS NOT DISTINCT FROM NEW.predecessor_digest
  ORDER BY g.runtime_configuration_generation_id FOR SHARE NOWAIT
 LOOP
  IF prior.participant_id<>NEW.participant_id OR prior.privacy_domain_id<>NEW.privacy_domain_id
   OR prior.state<>'FAILED' OR prior.activated_at IS NOT NULL
   OR prior.cigl_profile_selection IS DISTINCT FROM NEW.cigl_profile_selection
  THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
  SELECT * INTO STRICT work FROM control.configuration_work w
   WHERE w.participant_id=prior.participant_id AND w.privacy_domain_id=prior.privacy_domain_id
    AND w.runtime_configuration_generation_id=prior.runtime_configuration_generation_id FOR SHARE NOWAIT;
  payload:=openpc.runtime_generation_retry_failure_payload(prior,work);
  -- This is the existing configuration-result owner's canonical failure payload
  -- bound to its original committed authorization signature, not a new signature
  -- over a fabricated result or a new permission to execute.
  IF (NOT EXISTS(SELECT 1 FROM control.outbox_event e JOIN control.mutation_evidence a
    ON a.participant_id=e.participant_id AND a.privacy_domain_id=e.privacy_domain_id
     AND a.operation_id=work.operation_id AND a.aggregate_id=work.resource_id
     AND ((prior.cigl_profile_selection IS NULL AND a.action_intent_id='ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1'
       AND a.catalog_operation_id='CFG-OP-UPDATE-RUNTIME-TARGET')
       OR (prior.cigl_profile_selection IS NOT NULL AND openpc.current_action_intent_id()='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
        AND a.action_intent_id='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1' AND a.catalog_operation_id='CFG-OP-ACTIVATE-CIGL-PROFILES'))
    JOIN control.idempotency_record i ON i.participant_id=a.participant_id AND i.privacy_domain_id=a.privacy_domain_id
     AND i.operation_id=a.operation_id AND i.input_digest=a.candidate_digest
     AND i.terminal_state='COMMITTED' AND i.result_payload->>'state'='FAILED'
     AND i.result_payload->>'truthState'='FAILED'
    WHERE e.participant_id=work.participant_id AND e.privacy_domain_id=work.privacy_domain_id
     AND e.event_id=work.result_event_id AND e.aggregate_id=work.resource_id
     AND e.aggregate_type='runtime-targets' AND e.event_type='runtime-target.activation-failed.v1'
     AND e.payload_cbor=payload AND e.payload_digest=sha256(payload)
     AND e.cose_sign1=a.cose_sign1 AND octet_length(a.cose_sign1)>0
     AND a.evidence_digest=sha256(a.evidence_cbor))
   AND NOT EXISTS(SELECT 1 FROM control.outbox_event e
    JOIN control.idempotency_record i
      ON i.participant_id=e.participant_id AND i.privacy_domain_id=e.privacy_domain_id
     AND i.operation_id=work.operation_id AND i.terminal_state='COMMITTED'
     AND i.result_payload->>'state'='FAILED' AND i.result_payload->>'truthState'='FAILED'
    JOIN control.policy_activation_occurrence_target cohort
      ON cohort.configuration_work_id=work.configuration_work_id
     AND cohort.runtime_configuration_generation_id=prior.runtime_configuration_generation_id
     AND cohort.participant_id=work.participant_id AND cohort.privacy_domain_id=work.privacy_domain_id
     AND cohort.phase='FORWARD' AND cohort.state='FAILED'
    JOIN control.policy_activation_occurrence occurrence
      ON occurrence.activation_occurrence_id=cohort.activation_occurrence_id
     AND occurrence.participant_id=cohort.participant_id
     AND occurrence.privacy_domain_id=cohort.privacy_domain_id
     AND occurrence.state='FAILED'
    JOIN control.policy_activation activation
      ON activation.policy_activation_id=occurrence.activation_occurrence_id
     AND activation.participant_id=occurrence.participant_id
     AND activation.privacy_domain_id=occurrence.privacy_domain_id
     AND activation.state='FAILED_FENCED' AND activation.activated_at IS NULL
     AND activation.webauthn_assertion_binding_digest IS NOT NULL
    WHERE openpc.current_action_intent_id()='ACT-POLICY_ACTIVATE_RELEASE-V1'
      AND e.participant_id=work.participant_id AND e.privacy_domain_id=work.privacy_domain_id
      AND e.event_id=work.result_event_id AND e.aggregate_id=work.resource_id
      AND e.aggregate_type='runtime-targets' AND e.event_type='runtime-target.activation-failed.v1'
      AND e.payload_cbor=payload AND e.payload_digest=sha256(payload)
      AND octet_length(e.cose_sign1)>0))
   OR EXISTS(SELECT 1 FROM control.runtime_activation_observation o
    WHERE o.runtime_configuration_generation_id=prior.runtime_configuration_generation_id
     OR o.configuration_work_id=work.configuration_work_id)
   OR EXISTS(SELECT 1 FROM control.policy_activation_occurrence_target o
    LEFT JOIN control.policy_activation_occurrence occurrence
      ON occurrence.activation_occurrence_id=o.activation_occurrence_id
     AND occurrence.participant_id=o.participant_id
     AND occurrence.privacy_domain_id=o.privacy_domain_id
    WHERE (o.runtime_configuration_generation_id=prior.runtime_configuration_generation_id
       OR o.configuration_work_id=work.configuration_work_id)
      AND (o.phase<>'FORWARD' OR o.state<>'FAILED' OR occurrence.state IS DISTINCT FROM 'FAILED'))
   OR EXISTS(SELECT 1 FROM control.runtime_target_disposition_admission a
    WHERE a.runtime_target_id=prior.runtime_target_id AND (
     a.binding->'source'->>'original_work_id'=work.configuration_work_id::text
     OR a.binding->'source'->>'runtime_configuration_generation_id'=prior.runtime_configuration_generation_id::text
     OR (a.binding->'cause'->>'work_id'=work.configuration_work_id::text AND (
       (recovery_floor IS NOT NULL AND a.revision>recovery_floor+1 AND a.revision<=recovery_head.revision
        AND a.participant_id=prior.participant_id AND a.privacy_domain_id=prior.privacy_domain_id
        AND a.binding->'cause'->>'kind'='UndeliveredConfirmationRecovery'
        AND a.binding->'cause'->>'operation_id'=work.operation_id::text
        AND a.binding->'source'=recovery_head.binding->'source')
       OR
       -- The failed successor did not run. Its acknowledged withdrawal denied
       -- the predecessor, not this content generation. A fresh governed attempt
       -- keeps that denial and must issue/ACK its own handoff and activation.
       a.participant_id=prior.participant_id AND a.privacy_domain_id=prior.privacy_domain_id
       AND a.binding->>'action'='Withdraw' AND a.activation_proof IS NULL AND a.restoration_proof IS NULL
       AND a.binding->'cause'=jsonb_build_object('kind','Activation',
         'work_id',work.configuration_work_id::text,'operation_id',work.operation_id::text,'execution_attempt_id',NULL)
       AND (a.binding->'source'->>'capsule_digest'=substring(NEW.predecessor_digest from 8)
        OR (((NEW.cigl_profile_selection IS NULL
          AND openpc.current_action_intent_id()='ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1')
         OR (openpc.current_action_intent_id()='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
          -- A signed data refresh can precede any same-policy profile
          -- change. Verify the exact native lineage below, independent
          -- of which feature requested the governed retry.
          AND NEW.cigl_profile_selection IS NOT NULL
          AND NEW.policy_generation_digest=target.policy_generation_digest))
         AND openpc.runtime_retry_refresh_source_matches(NEW.runtime_target_id,
          NEW.predecessor_digest,NEW.policy_generation_digest,target.xds_version_digest,a.binding->'source')))
       AND (a.revision=(SELECT max(head.revision) FROM control.runtime_target_disposition_admission head
         WHERE head.participant_id=a.participant_id AND head.privacy_domain_id=a.privacy_domain_id
          AND head.runtime_target_id=a.runtime_target_id)
        OR (((openpc.current_action_intent_id()='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
          AND prior.cigl_profile_selection IS NOT NULL)
         OR (openpc.current_action_intent_id()='ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1'
          AND prior.cigl_profile_selection IS NULL))
         AND a.revision<(SELECT max(head.revision) FROM control.runtime_target_disposition_admission head
          WHERE head.participant_id=a.participant_id AND head.privacy_domain_id=a.privacy_domain_id
           AND head.runtime_target_id=a.runtime_target_id)
         -- The new historical exception requires the real current signed DENY;
         -- an unsigned abandoned head or missing history is not current custody.
         AND EXISTS(SELECT 1 FROM control.runtime_target_disposition_admission current_head
          JOIN control.runtime_target_disposition_delivery current_delivery
           ON current_delivery.participant_id=current_head.participant_id
            AND current_delivery.privacy_domain_id=current_head.privacy_domain_id
            AND current_delivery.runtime_target_id=current_head.runtime_target_id
            AND current_delivery.revision=current_head.revision
          JOIN control.runtime_target_disposition_acknowledgement current_ack
           ON current_ack.participant_id=current_delivery.participant_id
            AND current_ack.privacy_domain_id=current_delivery.privacy_domain_id
            AND current_ack.runtime_target_id=current_delivery.runtime_target_id
            AND current_ack.delivery_digest=current_delivery.delivery_digest
          WHERE current_head.participant_id=a.participant_id AND current_head.privacy_domain_id=a.privacy_domain_id
           AND current_head.runtime_target_id=a.runtime_target_id
           AND current_head.revision=(SELECT max(latest.revision) FROM control.runtime_target_disposition_admission latest
            WHERE latest.participant_id=a.participant_id AND latest.privacy_domain_id=a.privacy_domain_id
             AND latest.runtime_target_id=a.runtime_target_id)
           AND current_ack.claims->>'installed_state'='NewUseDenied')
         AND (SELECT count(*) FROM control.runtime_target_disposition_admission complete_history
          WHERE complete_history.participant_id=a.participant_id AND complete_history.privacy_domain_id=a.privacy_domain_id
           AND complete_history.runtime_target_id=a.runtime_target_id AND complete_history.revision>a.revision)
          =(SELECT max(latest.revision) FROM control.runtime_target_disposition_admission latest
            WHERE latest.participant_id=a.participant_id AND latest.privacy_domain_id=a.privacy_domain_id
             AND latest.runtime_target_id=a.runtime_target_id)-a.revision
         -- A historical denial stays valid only through an uninterrupted chain
         -- of acknowledged, terminal, unstarted withdrawals of this exact
         -- predecessor/content. History grants no fresh serving authority.
         AND NOT EXISTS(SELECT 1 FROM control.runtime_target_disposition_admission later
          WHERE later.participant_id=a.participant_id AND later.privacy_domain_id=a.privacy_domain_id
           AND later.runtime_target_id=a.runtime_target_id AND later.revision>a.revision
           AND (later.binding->>'action'='Withdraw'
            AND later.activation_proof IS NULL AND later.restoration_proof IS NULL
            AND later.binding->'source'=a.binding->'source'
            AND later.binding->'target'->>'participant_id'=a.binding->'target'->>'participant_id'
            AND later.binding->'target'->>'privacy_domain_id'=a.binding->'target'->>'privacy_domain_id'
            AND later.binding->'target'->>'target_id'=a.binding->'target'->>'target_id'
            AND later.binding->'target'->>'principal_id'=a.binding->'target'->>'principal_id'
            AND later.binding->'target'->'principal_epoch'=a.binding->'target'->'principal_epoch'
            AND EXISTS(SELECT 1 FROM control.configuration_work later_work
             JOIN control.runtime_configuration_generation later_prior
              ON later_prior.runtime_configuration_generation_id=later_work.runtime_configuration_generation_id
               AND later_prior.participant_id=later_work.participant_id
               AND later_prior.privacy_domain_id=later_work.privacy_domain_id
             WHERE later_work.participant_id=a.participant_id AND later_work.privacy_domain_id=a.privacy_domain_id
              AND later_work.runtime_target_id=a.runtime_target_id
              AND later.binding->'cause'=jsonb_build_object('kind','Activation',
               'work_id',later_work.configuration_work_id::text,'operation_id',later_work.operation_id::text,
               'execution_attempt_id',NULL)
              AND later_prior.runtime_target_id=NEW.runtime_target_id
              AND later_prior.generation_digest=NEW.generation_digest
              AND later_prior.predecessor_digest IS NOT DISTINCT FROM NEW.predecessor_digest
              AND later_prior.cigl_profile_selection IS NOT DISTINCT FROM NEW.cigl_profile_selection
              AND openpc.runtime_generation_retry_failure_payload(later_prior,later_work) IS NOT NULL)
            AND (openpc.runtime_unsigned_withdrawal_recoverable(later.runtime_target_id,later.revision::bigint,later.admission_digest)
             OR EXISTS(SELECT 1 FROM control.runtime_target_disposition_delivery later_delivery
              JOIN control.runtime_target_disposition_acknowledgement later_ack
               ON later_ack.participant_id=later_delivery.participant_id
                AND later_ack.privacy_domain_id=later_delivery.privacy_domain_id
                AND later_ack.runtime_target_id=later_delivery.runtime_target_id
                AND later_ack.delivery_digest=later_delivery.delivery_digest
              WHERE later_delivery.participant_id=later.participant_id
               AND later_delivery.privacy_domain_id=later.privacy_domain_id
               AND later_delivery.runtime_target_id=later.runtime_target_id
               AND later_delivery.revision=later.revision
               AND later_ack.claims->>'installed_state'='NewUseDenied'))
           ) IS NOT TRUE)))
       AND EXISTS(SELECT 1 FROM control.runtime_activation_observation original
         WHERE original.participant_id=a.participant_id AND original.privacy_domain_id=a.privacy_domain_id
          AND original.runtime_target_id=a.runtime_target_id
          AND original.capsule_digest='sha256:'||(a.binding->'source'->>'capsule_digest')
          AND original.configuration_work_id::text=a.binding->'source'->>'original_work_id'
          AND original.runtime_configuration_generation_id::text=a.binding->'source'->>'runtime_configuration_generation_id'
          AND original.configuration_work_id<>work.configuration_work_id
          AND original.runtime_configuration_generation_id<>prior.runtime_configuration_generation_id)
       AND (openpc.runtime_unsigned_withdrawal_recoverable(a.runtime_target_id,a.revision::bigint,a.admission_digest)
        OR EXISTS(SELECT 1 FROM control.runtime_target_disposition_delivery delivery
         JOIN control.runtime_target_disposition_acknowledgement acknowledgement
          ON acknowledgement.participant_id=delivery.participant_id AND acknowledgement.privacy_domain_id=delivery.privacy_domain_id
           AND acknowledgement.runtime_target_id=delivery.runtime_target_id AND acknowledgement.delivery_digest=delivery.delivery_digest
         WHERE delivery.participant_id=a.participant_id AND delivery.privacy_domain_id=a.privacy_domain_id
          AND delivery.runtime_target_id=a.runtime_target_id AND delivery.revision=a.revision
          AND acknowledgement.claims->>'installed_state'='NewUseDenied'))
       OR (openpc.current_action_intent_id()='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
        AND prior.cigl_profile_selection IS NOT NULL
        -- A completed restoration also settles the failed successor's denial.
        -- This is historical reconciliation, never authority to serve again.
        -- Accept only the exact adjacent signed withdrawal/restoration pair at
        -- the current head; unrelated, partial or later dispositions stay closed.
        AND EXISTS(SELECT 1 FROM control.runtime_target_disposition_admission restored
         JOIN control.runtime_target_disposition_admission withdrawn
          ON withdrawn.participant_id=restored.participant_id
           AND withdrawn.privacy_domain_id=restored.privacy_domain_id
           AND withdrawn.runtime_target_id=restored.runtime_target_id
           AND withdrawn.revision+1=restored.revision
         JOIN control.runtime_target_disposition_delivery restored_delivery
          ON restored_delivery.participant_id=restored.participant_id
           AND restored_delivery.privacy_domain_id=restored.privacy_domain_id
           AND restored_delivery.runtime_target_id=restored.runtime_target_id
           AND restored_delivery.revision=restored.revision
         JOIN control.runtime_target_disposition_acknowledgement restored_ack
          ON restored_ack.participant_id=restored_delivery.participant_id
           AND restored_ack.privacy_domain_id=restored_delivery.privacy_domain_id
           AND restored_ack.runtime_target_id=restored_delivery.runtime_target_id
           AND restored_ack.delivery_digest=restored_delivery.delivery_digest
         JOIN control.runtime_target_disposition_delivery withdrawn_delivery
          ON withdrawn_delivery.participant_id=withdrawn.participant_id
           AND withdrawn_delivery.privacy_domain_id=withdrawn.privacy_domain_id
           AND withdrawn_delivery.runtime_target_id=withdrawn.runtime_target_id
           AND withdrawn_delivery.revision=withdrawn.revision
         JOIN control.runtime_target_disposition_acknowledgement withdrawn_ack
          ON withdrawn_ack.participant_id=withdrawn_delivery.participant_id
           AND withdrawn_ack.privacy_domain_id=withdrawn_delivery.privacy_domain_id
           AND withdrawn_ack.runtime_target_id=withdrawn_delivery.runtime_target_id
           AND withdrawn_ack.delivery_digest=withdrawn_delivery.delivery_digest
         WHERE restored.participant_id=prior.participant_id
          AND restored.privacy_domain_id=prior.privacy_domain_id
          AND restored.runtime_target_id=prior.runtime_target_id
          AND a.revision IN (withdrawn.revision,restored.revision)
          AND restored.revision=(SELECT max(head.revision)
           FROM control.runtime_target_disposition_admission head
           WHERE head.participant_id=restored.participant_id
            AND head.privacy_domain_id=restored.privacy_domain_id
            AND head.runtime_target_id=restored.runtime_target_id)
          AND withdrawn.binding->>'action'='Withdraw'
          AND withdrawn.activation_proof IS NULL AND withdrawn.restoration_proof IS NULL
          AND restored.binding->>'action'='Restore'
          AND restored.activation_proof IS NULL AND restored.restoration_proof IS NOT NULL
          AND restored.binding->'cause'=jsonb_build_object('kind','Activation',
           'work_id',work.configuration_work_id::text,'operation_id',work.operation_id::text,
           'execution_attempt_id',NULL)
          AND withdrawn.binding->'cause'=restored.binding->'cause'
          AND a.binding->'cause'=restored.binding->'cause'
          AND withdrawn.binding->'source'=restored.binding->'source'
          AND a.binding->'source'=restored.binding->'source'
          AND withdrawn.binding->'target'=restored.binding->'target'
          AND a.binding->'target'=restored.binding->'target'
          AND restored.binding->'source'->>'capsule_digest'=substring(NEW.predecessor_digest from 8)
          AND withdrawn_ack.claims->>'installed_state'='NewUseDenied'
          AND restored_ack.claims->>'installed_state'='SuspensionCleared'
          AND EXISTS(SELECT 1 FROM control.runtime_activation_observation original
           WHERE original.participant_id=prior.participant_id
            AND original.privacy_domain_id=prior.privacy_domain_id
            AND original.runtime_target_id=prior.runtime_target_id
            AND original.capsule_digest=NEW.predecessor_digest
            AND original.configuration_work_id::text=restored.binding->'source'->>'original_work_id'
            AND original.runtime_configuration_generation_id::text=restored.binding->'source'->>'runtime_configuration_generation_id'
            AND original.configuration_work_id<>work.configuration_work_id
            AND original.runtime_configuration_generation_id<>prior.runtime_configuration_generation_id)))
     ) IS NOT TRUE)))
  THEN RAISE EXCEPTION 'PC-DATA-6007-RUNTIME-RETRY'; END IF;
 END LOOP;
 RETURN NEW;
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='PC-DATA-6007';
END $$;
REVOKE ALL ON FUNCTION openpc.guard_runtime_generation_retry() FROM PUBLIC;
DROP TRIGGER IF EXISTS runtime_generation_retry_guard ON control.runtime_configuration_generation;
CREATE TRIGGER runtime_generation_retry_guard BEFORE INSERT ON control.runtime_configuration_generation
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_generation_retry();
`;
