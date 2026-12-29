-- Use source expressions where PostgreSQL 18.6 does not round-trip a dump.
-- migrations/postgres/identity/0000_empty_living_lightning.sql 2184
ALTER TABLE control.action_intent DROP CONSTRAINT action_intent_operation_ck, ADD CONSTRAINT action_intent_operation_ck CHECK ("control"."action_intent"."operation_class" in ('READ','CREATE','UPDATE','DELETE','APPROVE','ACTIVATE','ROLLBACK','EXPORT','RECOVER','UNINSTALL'));
-- migrations/postgres/identity/0000_empty_living_lightning.sql 2375
ALTER TABLE control.action_intent DROP CONSTRAINT action_intent_risk_ck, ADD CONSTRAINT action_intent_risk_ck CHECK ("control"."action_intent"."risk_class" in ('LOW','STANDARD','HIGH','BREAK_GLASS'));
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 19819
ALTER TABLE control.audit_occurrence DROP CONSTRAINT audit_occurrence_digests_ck, ADD CONSTRAINT audit_occurrence_digests_ck CHECK (octet_length("control"."audit_occurrence"."receipt_cbor") between 1 and 65536 and octet_length("control"."audit_occurrence"."cose_sign1") between 1 and 66560 and "control"."audit_occurrence"."receipt_digest"=sha256("control"."audit_occurrence"."receipt_cbor") and "control"."audit_occurrence"."before_state_digest"=sha256("control"."audit_occurrence"."before_state_preimage") and "control"."audit_occurrence"."after_state_digest"=sha256("control"."audit_occurrence"."after_state_preimage") and "control"."audit_occurrence"."pre_commit_authority_digest"=sha256("control"."audit_occurrence"."authority_snapshot"));
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 19176
ALTER TABLE control.audit_occurrence DROP CONSTRAINT audit_occurrence_time_ck, ADD CONSTRAINT audit_occurrence_time_ck CHECK ("control"."audit_occurrence"."recorded_at_ns" between 0 and 18446744073709551615 and mod("control"."audit_occurrence"."recorded_at_ns",1000)=0);
-- migrations/postgres/identity/0030_absurd_greymalkin.sql 7780
ALTER TABLE control.authority_role DROP CONSTRAINT authority_role_origin_ck, ADD CONSTRAINT authority_role_origin_ck CHECK ("control"."authority_role"."origin" in ('GOVERNED','MIGRATED_ASSIGNMENT','BOOTSTRAP'));
-- migrations/postgres/identity/0030_absurd_greymalkin.sql 7672
ALTER TABLE control.authority_role DROP CONSTRAINT authority_role_state_ck, ADD CONSTRAINT authority_role_state_ck CHECK ("control"."authority_role"."state" in ('ACTIVE','ARCHIVED'));
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 14160
ALTER TABLE control.business_signing_key DROP CONSTRAINT business_signing_key_epoch_ck, ADD CONSTRAINT business_signing_key_epoch_ck CHECK ("control"."business_signing_key"."key_epoch" between 1 and 18446744073709551615 and "control"."business_signing_key"."workload_credential_epoch" between 0 and 18446744073709551615);
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 15537
ALTER TABLE control.business_signing_key DROP CONSTRAINT business_signing_key_trust_ck, ADD CONSTRAINT business_signing_key_trust_ck CHECK (octet_length("control"."business_signing_key"."trust_preimage") between 1 and 65536 and octet_length("control"."business_signing_key"."trust_digest")=32 and "control"."business_signing_key"."trust_digest"=sha256("control"."business_signing_key"."trust_preimage"));
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 12255
ALTER TABLE control.business_signing_key_state DROP CONSTRAINT business_signing_state_change_ck, ADD CONSTRAINT business_signing_state_change_ck CHECK ("control"."business_signing_key_state"."changed_at_ns" between 0 and 18446744073709551615 and mod("control"."business_signing_key_state"."changed_at_ns",1000)=0 and length("control"."business_signing_key_state"."change_reference") between 1 and 256 and octet_length("control"."business_signing_key_state"."change_digest")=32);
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 16643
ALTER TABLE control.business_signing_selection DROP CONSTRAINT business_signing_selection_change_ck, ADD CONSTRAINT business_signing_selection_change_ck CHECK ("control"."business_signing_selection"."changed_at_ns" between 0 and 18446744073709551615 and mod("control"."business_signing_selection"."changed_at_ns",1000)=0 and length("control"."business_signing_selection"."change_reference") between 1 and 256 and octet_length("control"."business_signing_selection"."change_digest")=32);
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 44198
ALTER TABLE control.business_signing_selection DROP CONSTRAINT business_signing_selection_version_ck, ADD CONSTRAINT business_signing_selection_version_ck CHECK ("control"."business_signing_selection"."row_version" between 1 and 18446744073709551615 and "control"."business_signing_selection"."fence_generation" between 1 and 18446744073709551615 and "control"."business_signing_selection"."admission_version" between 1 and 18446744073709551615);
-- migrations/postgres/control-api/0029_giant_madelyne_pryor.sql 2651
ALTER TABLE control.cigl_profile_dependency_path DROP CONSTRAINT cigl_profile_path_ordinal_ck, ADD CONSTRAINT cigl_profile_path_ordinal_ck CHECK ("control"."cigl_profile_dependency_path"."ordinal" between 1 and 2048 and "control"."cigl_profile_dependency_path"."document"->>'ordinal'="control"."cigl_profile_dependency_path"."ordinal"::text);
-- migrations/postgres/control-api/0018_third_caretaker.sql 1058
ALTER TABLE control.contract_governance_association DROP CONSTRAINT contract_association_bytes_ck, ADD CONSTRAINT contract_association_bytes_ck CHECK (octet_length("control"."contract_governance_association"."document_bytes") between 1 and 4096 and "control"."contract_governance_association"."semantic_digest" ~ '^sha256:[0-9a-f]{64}$');
-- migrations/postgres/control-api/0018_third_caretaker.sql 635
ALTER TABLE control.contract_governance_association DROP CONSTRAINT contract_association_sequences_ck, ADD CONSTRAINT contract_association_sequences_ck CHECK ("control"."contract_governance_association"."activation_sequence" between 1 and 18446744073709551615 and "control"."contract_governance_association"."current_sequence" between "control"."contract_governance_association"."activation_sequence" and 18446744073709551615 and "control"."contract_governance_association"."participant_epoch" between 1 and 18446744073709551615);
-- migrations/postgres/control-api/0058_evidence_local_deletion.sql 2931
ALTER TABLE control.deletion_job DROP CONSTRAINT deletion_job_accounting_ck, ADD CONSTRAINT deletion_job_accounting_ck CHECK ("control"."deletion_job"."before_used_bytes" between 1 and 1073741824 and
    (("control"."deletion_job"."state"='EXECUTING' and "control"."deletion_job"."after_used_bytes" is null) or ("control"."deletion_job"."state"='SUCCEEDED' and "control"."deletion_job"."after_used_bytes" is not null and "control"."deletion_job"."after_used_bytes">=0 and "control"."deletion_job"."after_used_bytes"="control"."deletion_job"."before_used_bytes"-"control"."deletion_job"."deleted_bytes")));
-- migrations/postgres/control-api/0051_dashing_purple_man.sql 415
ALTER TABLE control.evidence_export_output DROP CONSTRAINT evidence_export_output_digest_ck, ADD CONSTRAINT evidence_export_output_digest_ck CHECK (octet_length("control"."evidence_export_output"."artifact") between 1 and 1048576 and "control"."evidence_export_output"."output_digest"='sha256:'||encode(sha256("control"."evidence_export_output"."artifact"),'hex'));
-- migrations/postgres/control-api/0051_dashing_purple_man.sql 2434
ALTER TABLE control.evidence_export_request DROP CONSTRAINT evidence_export_request_revision_ck, ADD CONSTRAINT evidence_export_request_revision_ck CHECK ("control"."evidence_export_request"."revision" between 1 and 18446744073709551615 and "control"."evidence_export_request"."checkpoint" between 0 and 18446744073709551615);
-- migrations/postgres/control-api/0114_evidence_kms.sql 991
ALTER TABLE control.evidence_kms_attempt DROP CONSTRAINT evidence_kms_attempt_request_ck, ADD CONSTRAINT evidence_kms_attempt_request_ck CHECK (octet_length("control"."evidence_kms_attempt"."request_bytes") between 1 and 32768
    and "control"."evidence_kms_attempt"."request_digest"='sha256:'||encode(sha256("control"."evidence_kms_attempt"."request_bytes"),'hex')
    and "control"."evidence_kms_attempt"."object_version"='1' and "control"."evidence_kms_attempt"."object_intent_digest" ~ '^sha256:[0-9a-f]{64}$'
    and "control"."evidence_kms_attempt"."authority_digest" ~ '^sha256:[0-9a-f]{64}$');
-- migrations/postgres/control-api/0114_evidence_kms.sql 1502
ALTER TABLE control.evidence_kms_attempt DROP CONSTRAINT evidence_kms_attempt_result_ck, ADD CONSTRAINT evidence_kms_attempt_result_ck CHECK (("control"."evidence_kms_attempt"."state" in ('PROVED','REJECTED'))=("control"."evidence_kms_attempt"."result_receipt_bytes" is not null)
    and ("control"."evidence_kms_attempt"."result_receipt_bytes" is null)=("control"."evidence_kms_attempt"."result_receipt_digest" is null)
    and ("control"."evidence_kms_attempt"."result_receipt_bytes" is null or (octet_length("control"."evidence_kms_attempt"."result_receipt_bytes") between 1 and 262144
    and "control"."evidence_kms_attempt"."result_receipt_digest"='sha256:'||encode(sha256("control"."evidence_kms_attempt"."result_receipt_bytes"),'hex'))));
-- migrations/postgres/control-api/0114_evidence_kms.sql 3648
ALTER TABLE control.evidence_kms_exchange DROP CONSTRAINT evidence_kms_exchange_receipt_ck, ADD CONSTRAINT evidence_kms_exchange_receipt_ck CHECK (("control"."evidence_kms_exchange"."state" in ('PROVED','REJECTED'))=("control"."evidence_kms_exchange"."receipt_bytes" is not null)
    and ("control"."evidence_kms_exchange"."receipt_bytes" is null)=("control"."evidence_kms_exchange"."receipt_digest" is null)
    and ("control"."evidence_kms_exchange"."receipt_bytes" is null)=("control"."evidence_kms_exchange"."provider_sequence" is null)
    and ("control"."evidence_kms_exchange"."receipt_bytes" is null)=("control"."evidence_kms_exchange"."recovery_floor" is null)
    and ("control"."evidence_kms_exchange"."receipt_bytes" is null or (octet_length("control"."evidence_kms_exchange"."receipt_bytes") between 1 and 262144
    and "control"."evidence_kms_exchange"."receipt_digest"='sha256:'||encode(sha256("control"."evidence_kms_exchange"."receipt_bytes"),'hex')
    and "control"."evidence_kms_exchange"."provider_sequence" between 1 and 18446744073709551615
    and "control"."evidence_kms_exchange"."recovery_floor" between 1 and "control"."evidence_kms_exchange"."provider_sequence")));
-- migrations/postgres/control-api/0114_evidence_kms.sql 5616
ALTER TABLE control.evidence_kms_installation DROP CONSTRAINT evidence_kms_installation_digest_ck, ADD CONSTRAINT evidence_kms_installation_digest_ck CHECK (octet_length("control"."evidence_kms_installation"."pins_bytes") between 1 and 16384
    and "control"."evidence_kms_installation"."installation_digest"='sha256:'||encode(sha256("control"."evidence_kms_installation"."pins_bytes"),'hex'));
-- migrations/postgres/control-api/0074_projection_deletion.sql 1382
ALTER TABLE control.evidence_projection_retirement DROP CONSTRAINT evidence_projection_retirement_size_ck, ADD CONSTRAINT evidence_projection_retirement_size_ck CHECK ("control"."evidence_projection_retirement"."projection_bytes" between 1 and 16384 and "control"."evidence_projection_retirement"."sequence">0 and jsonb_typeof("control"."evidence_projection_retirement"."preservation_metadata")='object' and octet_length("control"."evidence_projection_retirement"."preservation_metadata"::text)<=2048);
-- migrations/postgres/identity/0017_absurd_the_initiative.sql 21419
ALTER TABLE control.evidence_record DROP CONSTRAINT evidence_record_time_ck, ADD CONSTRAINT evidence_record_time_ck CHECK ("control"."evidence_record"."recorded_at_ns" between 0 and 18446744073709551615 and mod("control"."evidence_record"."recorded_at_ns",1000)=0);
-- migrations/postgres/control-api/0049_cultured_cerebro.sql 4583
ALTER TABLE control.evidence_stream DROP CONSTRAINT evidence_stream_capacity_ck, ADD CONSTRAINT evidence_stream_capacity_ck CHECK ("control"."evidence_stream"."capacity_bytes" between 1024 and 1073741824 and "control"."evidence_stream"."used_bytes" between 0 and "control"."evidence_stream"."capacity_bytes");
-- migrations/postgres/control-api/0049_cultured_cerebro.sql 4206
ALTER TABLE control.evidence_stream DROP CONSTRAINT evidence_stream_sequence_ck, ADD CONSTRAINT evidence_stream_sequence_ck CHECK ("control"."evidence_stream"."last_sequence" between 0 and 18446744073709551615 and (("control"."evidence_stream"."last_sequence"=0 and "control"."evidence_stream"."last_segment_digest" is null) or ("control"."evidence_stream"."last_sequence">0 and "control"."evidence_stream"."last_segment_digest" ~ '^sha256:[0-9a-f]{64}$')));
-- migrations/postgres/control-api/0114_evidence_kms.sql 6518
ALTER TABLE control.evidence_wrapped_key DROP CONSTRAINT evidence_wrapped_key_bytes_ck, ADD CONSTRAINT evidence_wrapped_key_bytes_ck CHECK (octet_length("control"."evidence_wrapped_key"."record_bytes") between 1 and 65536
    and octet_length("control"."evidence_wrapped_key"."record_cose") between 1 and 131072
    and "control"."evidence_wrapped_key"."key_id"='sha256:'||encode(sha256("control"."evidence_wrapped_key"."record_bytes"),'hex'));
-- migrations/postgres/control-api/0096_smart_carlie_cooper.sql 1613
ALTER TABLE control.fact_consumer_failure_signer DROP CONSTRAINT fact_failure_signer_time_ck, ADD CONSTRAINT fact_failure_signer_time_ck CHECK ("control"."fact_consumer_failure_signer"."valid_from_ms" between 0 and 9007199254740991 and "control"."fact_consumer_failure_signer"."valid_until_ms" between "control"."fact_consumer_failure_signer"."valid_from_ms"+1 and 9007199254740991);
-- migrations/postgres/control-api/0095_fleet-delivery-retry.sql 1629
ALTER TABLE control.fleet_fact_delivery DROP CONSTRAINT fleet_delivery_budget_ck, ADD CONSTRAINT fleet_delivery_budget_ck CHECK ("control"."fleet_fact_delivery"."maximum_attempts" between 1 and 1000 and "control"."fleet_fact_delivery"."failed_attempts" between 0 and "control"."fleet_fact_delivery"."maximum_attempts" and "control"."fleet_fact_delivery"."initial_backoff_ms" between 1 and 3600000 and "control"."fleet_fact_delivery"."maximum_backoff_ms" between "control"."fleet_fact_delivery"."initial_backoff_ms" and 3600000 and "control"."fleet_fact_delivery"."lease_generation" between 0 and 18446744073709551615);
-- migrations/postgres/control-api/0095_fleet-delivery-retry.sql 1399
ALTER TABLE control.fleet_fact_delivery DROP CONSTRAINT fleet_delivery_material_ck, ADD CONSTRAINT fleet_delivery_material_ck CHECK (octet_length("control"."fleet_fact_delivery"."material") between 1 and 65536 and "control"."fleet_fact_delivery"."material_digest"=sha256("control"."fleet_fact_delivery"."material"));
-- migrations/postgres/control-api/0095_fleet-delivery-retry.sql 2849
ALTER TABLE control.fleet_fact_delivery DROP CONSTRAINT fleet_delivery_time_ck, ADD CONSTRAINT fleet_delivery_time_ck CHECK ("control"."fleet_fact_delivery"."next_attempt_ms" between 0 and 9007199254740991 and ("control"."fleet_fact_delivery"."lease_until_ms" is null or "control"."fleet_fact_delivery"."lease_until_ms" between 0 and 9007199254740991));
-- migrations/postgres/control-api/0095_fleet-delivery-retry.sql 3927
ALTER TABLE control.fleet_fact_delivery_attempt DROP CONSTRAINT fleet_delivery_attempt_time_ck, ADD CONSTRAINT fleet_delivery_attempt_time_ck CHECK ("control"."fleet_fact_delivery_attempt"."started_at_ms" between 0 and 9007199254740991 and "control"."fleet_fact_delivery_attempt"."lease_until_ms">"control"."fleet_fact_delivery_attempt"."started_at_ms" and "control"."fleet_fact_delivery_attempt"."lease_until_ms"<=9007199254740991 and ("control"."fleet_fact_delivery_attempt"."ended_at_ms" is null or "control"."fleet_fact_delivery_attempt"."ended_at_ms" between "control"."fleet_fact_delivery_attempt"."started_at_ms" and 9007199254740991) and "control"."fleet_fact_delivery_attempt"."lease_generation" between 1 and 18446744073709551615);
-- migrations/postgres/identity/0229_nervous_maverick.sql 2016
ALTER TABLE control.foundation_policy_confirmation DROP CONSTRAINT foundation_confirmation_proof_ck, ADD CONSTRAINT foundation_confirmation_proof_ck CHECK (length("control"."foundation_policy_confirmation"."challenge") between 32 and 256 and length("control"."foundation_policy_confirmation"."assertion") between 1 and 32768);
-- migrations/postgres/identity/0249_module_successor_operation.sql 700
ALTER TABLE control.idempotency_record DROP CONSTRAINT idempotency_catalog_operation_ck, ADD CONSTRAINT idempotency_catalog_operation_ck CHECK ("control"."idempotency_record"."catalog_operation_id" = 'LEGACY' or "control"."idempotency_record"."catalog_operation_id" ~ '^(ID|CFG)-OP-[A-Z0-9-]+$' or "control"."idempotency_record"."catalog_operation_id"='MOD-OP-UPGRADE' or "control"."idempotency_record"."catalog_operation_id" in ('MOD-OP-REGISTER','MOD-OP-INSTALL','MOD-OP-ENABLE','MOD-OP-DISABLE') or "control"."idempotency_record"."catalog_operation_id" = 'POL-OP-ACTIVATE' or "control"."idempotency_record"."catalog_operation_id" in ('OPS-OP-ADVANCE-SIGNING-KEY-ROTATION','OPS-OP-RECOVER-SIGNING-KEY-ROTATION'));
-- migrations/postgres/identity/0107_oval_falcon.sql 7823
ALTER TABLE control.identity_envelope_proposal DROP CONSTRAINT identity_envelope_proposal_bytes_ck, ADD CONSTRAINT identity_envelope_proposal_bytes_ck CHECK (octet_length("control"."identity_envelope_proposal"."proposal_cbor") between 1 and 65536 and octet_length("control"."identity_envelope_proposal"."proposal_digest")=32 and "control"."identity_envelope_proposal"."proposal_digest"=sha256("control"."identity_envelope_proposal"."proposal_cbor"));
-- migrations/postgres/identity/0028_slim_vengeance.sql 11868
ALTER TABLE control.identity_runtime_snapshot DROP CONSTRAINT identity_runtime_snapshot_count_ck, ADD CONSTRAINT identity_runtime_snapshot_count_ck CHECK ("control"."identity_runtime_snapshot"."actor_count" between 1 and 8192 and "control"."identity_runtime_snapshot"."shard_count" between 1 and 256);
-- migrations/postgres/identity/0085_installed_secret_recipient.sql 7628
ALTER TABLE control.installed_secret_recipient DROP CONSTRAINT installed_secret_recipient_bounds_ck, ADD CONSTRAINT installed_secret_recipient_bounds_ck CHECK ("control"."installed_secret_recipient"."generation" between 1 and 18446744073709551615 and "control"."installed_secret_recipient"."workload_credential_epoch" between 0 and 18446744073709551615 and length("control"."installed_secret_recipient"."admission_reference") between 1 and 256);
-- migrations/postgres/policy/0015_module_successor_transition.sql 1478
ALTER TABLE control.module_successor_transition DROP CONSTRAINT module_successor_transition_size_ck, ADD CONSTRAINT module_successor_transition_size_ck CHECK (
    octet_length("control"."module_successor_transition"."members_cbor") BETWEEN 1 AND 65536
    AND octet_length("control"."module_successor_transition"."preservation_evidence") BETWEEN 1 AND 65536
    AND octet_length("control"."module_successor_transition"."comparison_evidence") BETWEEN 1 AND 65536);
-- migrations/postgres/identity/0206_last_richard_fisk.sql 23267
ALTER POLICY "platform_recovery_pending_expiry_effect_read" ON "control"."mutation_candidate" TO openpc_control_owner USING (openpc.matches_participant("control"."mutation_candidate"."participant_id") and openpc.matches_privacy("control"."mutation_candidate"."privacy_domain_id")
      and exists(select 1 from control.platform_recovery_enrollment source
        where source.participant_id="control"."mutation_candidate"."participant_id" and source.privacy_domain_id="control"."mutation_candidate"."privacy_domain_id"
          and openpc.platform_recovery_continuation_root_matches(source.platform_context_id,source.participant_id,source.root_epoch,source.root_revision)
          and ((source.source_purpose='ROOT_EXPIRY_RECOVERY_CONTINUATION' and source.document->>'schemaVersion'='3')
            or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='4'))
          and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.state='ACTIVE' and source.row_version=1
          and source.document->>'assurance'='LOCAL_QA_VIRTUAL_AUTHENTICATOR'
          and current_setting('openpc.local_qa_runtime',true) is not distinct from '1'
          and source.valid_from<=clock_timestamp() and source.valid_until>clock_timestamp()
          and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1')
          and (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='4'
      and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
        or (openpc.current_action_intent_id()='ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'
          and exists(select 1 from control.platform_recovery_case lease
            where lease.participant_id=source.participant_id and lease.privacy_domain_id=source.privacy_domain_id
              and lease.enrollment_id=source.enrollment_id
              and lease.enrollment_revision=source.row_version and lease.enrollment_digest=source.document_digest
              and lease.state='ACTIVE' and lease.valid_from<=clock_timestamp() and lease.valid_until>clock_timestamp()
              and lease.intent->>'schema'='pc.identity.platform-recovery-intent'
              and lease.intent ? 'approvalContinuation'
              and lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}'
              and lease.activation_operation_id is not null
              and lease.activation_evidence_digest=sha256(lease.activation_evidence_cbor)
              and octet_length(lease.activation_cose)>0
              and jsonb_typeof(lease.lease_bindings)='array' and jsonb_array_length(lease.lease_bindings)=2
)))
      and exists(select 1 from jsonb_array_elements(source.document#>'{source,pendingExpiry,administrators}') partial_effect
        where ("control"."mutation_candidate"."resource_id"::text=partial_effect->>'envelopeId'
          and "control"."mutation_candidate"."catalog_operation_id" in ('ID-OP-ENVELOPE-CREATE','ID-OP-ENVELOPE-ACTIVATE'))))));
-- migrations/postgres/identity/0249_module_successor_operation.sql 13687
ALTER TABLE control.mutation_evidence DROP CONSTRAINT mutation_evidence_catalog_operation_ck, ADD CONSTRAINT mutation_evidence_catalog_operation_ck CHECK ("control"."mutation_evidence"."catalog_operation_id" = 'LEGACY' or "control"."mutation_evidence"."catalog_operation_id" ~ '^(ID|CFG)-OP-[A-Z0-9-]+$' or "control"."mutation_evidence"."catalog_operation_id"='MOD-OP-UPGRADE' or "control"."mutation_evidence"."catalog_operation_id" in ('MOD-OP-REGISTER','MOD-OP-INSTALL','MOD-OP-ENABLE','MOD-OP-DISABLE') or "control"."mutation_evidence"."catalog_operation_id" = 'POL-OP-ACTIVATE' or "control"."mutation_evidence"."catalog_operation_id" in ('OPS-OP-ADVANCE-SIGNING-KEY-ROTATION','OPS-OP-RECOVER-SIGNING-KEY-ROTATION'));
-- migrations/postgres/control-api/0163_notification_async_custody.sql 5012
ALTER TABLE control.notification_async_work_transition DROP CONSTRAINT notification_async_transition_bytes_ck, ADD CONSTRAINT notification_async_transition_bytes_ck CHECK (octet_length("control"."notification_async_work_transition"."transition_bytes") between 1 and 1048576 and "control"."notification_async_work_transition"."transition_digest"='sha256:'||encode(sha256("control"."notification_async_work_transition"."transition_bytes"),'hex') and "control"."notification_async_work_transition"."recorded_at_ms" between 0 and 9007199254740991);
-- migrations/postgres/control-api/0137_notification_result_owners.sql 1215
ALTER TABLE control.notification_cancellation_signing DROP CONSTRAINT notification_cancel_signing_preimage_ck, ADD CONSTRAINT notification_cancel_signing_preimage_ck CHECK (octet_length("control"."notification_cancellation_signing"."preparation_bytes") between 1 and 1048576 and "control"."notification_cancellation_signing"."preparation_digest"='sha256:'||encode(sha256("control"."notification_cancellation_signing"."preparation_bytes"),'hex') and "control"."notification_cancellation_signing"."request_digest" ~ '^sha256:[0-9a-f]{64}$');
-- migrations/postgres/control-api/0156_notification_completion_shared.sql 753
ALTER TABLE control.notification_completion_attempt DROP CONSTRAINT completion_attempt_bytes_ck, ADD CONSTRAINT completion_attempt_bytes_ck CHECK (octet_length("control"."notification_completion_attempt"."attempt_bytes") between 1 and 4096 and "control"."notification_completion_attempt"."attempt_digest"='sha256:'||encode(sha256("control"."notification_completion_attempt"."attempt_bytes"),'hex'));
-- migrations/postgres/control-api/0156_notification_completion_shared.sql 6763
ALTER TABLE control.notification_completion_disposition DROP CONSTRAINT completion_disposition_bytes_ck, ADD CONSTRAINT completion_disposition_bytes_ck CHECK (octet_length("control"."notification_completion_disposition"."transition_bytes") between 1 and 1048576 and "control"."notification_completion_disposition"."transition_digest"='sha256:'||encode(sha256("control"."notification_completion_disposition"."transition_bytes"),'hex') and octet_length("control"."notification_completion_disposition"."receipt_payload") between 1 and 65536 and octet_length("control"."notification_completion_disposition"."cose_sign1") between 65 and 131072);
-- migrations/postgres/control-api/0156_notification_completion_shared.sql 2021
ALTER TABLE control.notification_completion_disposition_signer_installation DROP CONSTRAINT completion_signer_bytes_ck, ADD CONSTRAINT completion_signer_bytes_ck CHECK (octet_length("control"."notification_completion_disposition_signer_installation"."trust_bytes") between 1 and 65536 and "control"."notification_completion_disposition_signer_installation"."trust_digest"='sha256:'||encode(sha256("control"."notification_completion_disposition_signer_installation"."trust_bytes"),'hex'));
-- migrations/postgres/control-api/0156_notification_completion_shared.sql 3534
ALTER TABLE control.notification_completion_disposition_signing DROP CONSTRAINT completion_signing_bytes_ck, ADD CONSTRAINT completion_signing_bytes_ck CHECK (octet_length("control"."notification_completion_disposition_signing"."preparation_bytes") between 1 and 1048576 and "control"."notification_completion_disposition_signing"."preparation_digest"='sha256:'||encode(sha256("control"."notification_completion_disposition_signing"."preparation_bytes"),'hex'));
-- migrations/postgres/control-api/0156_notification_completion_shared.sql 7997
ALTER TABLE control.notification_completion_source DROP CONSTRAINT completion_source_bytes_ck, ADD CONSTRAINT completion_source_bytes_ck CHECK (octet_length("control"."notification_completion_source"."source_bytes") between 1 and 524288 and "control"."notification_completion_source"."source_digest"='sha256:'||encode(sha256("control"."notification_completion_source"."source_bytes"),'hex'));
-- migrations/postgres/control-api/0126_breezy_korath.sql 1469
ALTER TABLE control.notification_delivery DROP CONSTRAINT notification_delivery_budget_ck, ADD CONSTRAINT notification_delivery_budget_ck CHECK ("control"."notification_delivery"."attempt_count" between 0 and 6 and "control"."notification_delivery"."attempt_limit" between 0 and 6);
-- migrations/postgres/control-api/0126_breezy_korath.sql 880
ALTER TABLE control.notification_delivery DROP CONSTRAINT notification_delivery_budget_provenance_ck, ADD CONSTRAINT notification_delivery_budget_provenance_ck CHECK ("control"."notification_delivery"."budget_configured_limit" between 0 and 100
          and "control"."notification_delivery"."attempt_limit"<=least("control"."notification_delivery"."budget_configured_limit",6)
          and "control"."notification_delivery"."budget_effective_digest" ~ '^sha256:[0-9a-f]{64}$'
          and "control"."notification_delivery"."budget_worker_installation_digest" ~ '^sha256:[0-9a-f]{64}$'
          and "control"."notification_delivery"."budget_environment_id" ~ '^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$');
-- migrations/postgres/control-api/0130_spooky_rachel_grey.sql 741
ALTER TABLE control.notification_delivery_attempt DROP CONSTRAINT notification_attempt_count_ck, ADD CONSTRAINT notification_attempt_count_ck CHECK ("control"."notification_delivery_attempt"."attempt_number" between 1 and 6 and "control"."notification_delivery_attempt"."started_at_ms" between 0 and 9007199254740991
    and "control"."notification_delivery_attempt"."worker_credential_epoch" between 0 and 18446744073709551615);
-- migrations/postgres/control-api/0137_notification_result_owners.sql 5444
ALTER TABLE control.notification_delivery_cancellation DROP CONSTRAINT notification_cancellation_transition_ck, ADD CONSTRAINT notification_cancellation_transition_ck CHECK (octet_length("control"."notification_delivery_cancellation"."transition_bytes") between 1 and 1048576 and "control"."notification_delivery_cancellation"."transition_digest"='sha256:'||encode(sha256("control"."notification_delivery_cancellation"."transition_bytes"),'hex'));
-- migrations/postgres/control-api/0133_salty_the_santerians.sql 663
ALTER TABLE control.notification_delivery_dispatch_intent DROP CONSTRAINT notification_dispatch_state_ck, ADD CONSTRAINT notification_dispatch_state_ck CHECK ("control"."notification_delivery_dispatch_intent"."delivery_revision" between 2 and 18446744073709551615 and "control"."notification_delivery_dispatch_intent"."receipt_digest" ~ '^sha256:[0-9a-f]{64}$'
 and (("control"."notification_delivery_dispatch_intent"."state"='PENDING' and "control"."notification_delivery_dispatch_intent"."claim_token" is null and "control"."notification_delivery_dispatch_intent"."claimed_at_ms" is null)
 or ("control"."notification_delivery_dispatch_intent"."state"='CLAIMED' and "control"."notification_delivery_dispatch_intent"."claim_token" is not null and "control"."notification_delivery_dispatch_intent"."claim_token" ~ '^[0-9a-f]{64}$' and "control"."notification_delivery_dispatch_intent"."claimed_at_ms" is not null and "control"."notification_delivery_dispatch_intent"."claimed_at_ms" between 0 and 9007199254740991)));
-- migrations/postgres/control-api/0137_notification_result_owners.sql 13065
ALTER TABLE control.notification_delivery_outcome DROP CONSTRAINT notification_outcome_receipt_ck, ADD CONSTRAINT notification_outcome_receipt_ck CHECK (octet_length("control"."notification_delivery_outcome"."receipt_payload") between 1 and 65536 and octet_length("control"."notification_delivery_outcome"."cose_sign1") between 65 and 131072 and "control"."notification_delivery_outcome"."receipt_digest"='sha256:'||encode(sha256("control"."notification_delivery_outcome"."receipt_payload"),'hex'));
-- migrations/postgres/control-api/0137_notification_result_owners.sql 12754
ALTER TABLE control.notification_delivery_outcome DROP CONSTRAINT notification_outcome_transition_ck, ADD CONSTRAINT notification_outcome_transition_ck CHECK (octet_length("control"."notification_delivery_outcome"."transition_bytes") between 1 and 524288 and "control"."notification_delivery_outcome"."transition_digest"='sha256:'||encode(sha256("control"."notification_delivery_outcome"."transition_bytes"),'hex'));
-- migrations/postgres/control-api/0137_notification_result_owners.sql 8666
ALTER TABLE control.notification_delivery_outcome_signing DROP CONSTRAINT notification_outcome_signing_preparation_ck, ADD CONSTRAINT notification_outcome_signing_preparation_ck CHECK (octet_length("control"."notification_delivery_outcome_signing"."preparation_bytes") between 1 and 524288 and "control"."notification_delivery_outcome_signing"."preparation_digest"='sha256:'||encode(sha256("control"."notification_delivery_outcome_signing"."preparation_bytes"),'hex'));
-- migrations/postgres/control-api/0127_busy_the_order.sql 1907
ALTER TABLE control.notification_delivery_preparation DROP CONSTRAINT notification_delivery_preparation_bytes_ck, ADD CONSTRAINT notification_delivery_preparation_bytes_ck CHECK (octet_length("control"."notification_delivery_preparation"."preparation_bytes") between 1 and 262144 and "control"."notification_delivery_preparation"."preparation_digest"='sha256:'||encode(sha256("control"."notification_delivery_preparation"."preparation_bytes"),'hex'));
-- migrations/postgres/control-api/0127_busy_the_order.sql 1201
ALTER TABLE control.notification_delivery_preparation DROP CONSTRAINT notification_delivery_preparation_revision_ck, ADD CONSTRAINT notification_delivery_preparation_revision_ck CHECK ("control"."notification_delivery_preparation"."delivery_revision" between 1 and 18446744073709551614 and "control"."notification_delivery_preparation"."attempt_number" between 1 and 6);
-- migrations/postgres/control-api/0130_spooky_rachel_grey.sql 3336
ALTER TABLE control.notification_delivery_signing DROP CONSTRAINT notification_delivery_signing_bytes_ck, ADD CONSTRAINT notification_delivery_signing_bytes_ck CHECK (octet_length("control"."notification_delivery_signing"."preparation_bytes") between 1 and 524288 and "control"."notification_delivery_signing"."preparation_digest"='sha256:'||encode(sha256("control"."notification_delivery_signing"."preparation_bytes"),'hex'));
-- migrations/postgres/control-api/0130_spooky_rachel_grey.sql 7744
ALTER TABLE control.notification_delivery_start DROP CONSTRAINT notification_delivery_start_receipt_ck, ADD CONSTRAINT notification_delivery_start_receipt_ck CHECK (octet_length("control"."notification_delivery_start"."receipt_payload") between 1 and 65536 and octet_length("control"."notification_delivery_start"."cose_sign1") between 65 and 131072 and "control"."notification_delivery_start"."receipt_digest"='sha256:'||encode(sha256("control"."notification_delivery_start"."receipt_payload"),'hex'));
-- migrations/postgres/control-api/0130_spooky_rachel_grey.sql 7432
ALTER TABLE control.notification_delivery_start DROP CONSTRAINT notification_delivery_start_transition_ck, ADD CONSTRAINT notification_delivery_start_transition_ck CHECK (octet_length("control"."notification_delivery_start"."transition_bytes") between 1 and 262144 and "control"."notification_delivery_start"."transition_digest"='sha256:'||encode(sha256("control"."notification_delivery_start"."transition_bytes"),'hex'));
-- migrations/postgres/control-api/0118_notification_key_custody.sql 2062
ALTER TABLE control.notification_key_preparation DROP CONSTRAINT notification_key_preparation_bytes_ck, ADD CONSTRAINT notification_key_preparation_bytes_ck CHECK (octet_length("control"."notification_key_preparation"."preparation_bytes") between 1 and 32768 and "control"."notification_key_preparation"."preparation_digest"='sha256:'||encode(sha256("control"."notification_key_preparation"."preparation_bytes"),'hex'));
-- migrations/postgres/control-api/0123_curved_firelord.sql 805
ALTER TABLE control.notification_occurrence_observation DROP CONSTRAINT notification_occurrence_observation_bytes_ck, ADD CONSTRAINT notification_occurrence_observation_bytes_ck CHECK (octet_length("control"."notification_occurrence_observation"."receipt_payload") between 1 and 65536 and octet_length("control"."notification_occurrence_observation"."cose_sign1") between 65 and 131072 and "control"."notification_occurrence_observation"."receipt_digest"='sha256:'||encode(sha256("control"."notification_occurrence_observation"."receipt_payload"),'hex'));
-- migrations/postgres/control-api/0123_curved_firelord.sql 2523
ALTER TABLE control.notification_occurrence_preparation DROP CONSTRAINT notification_occurrence_preparation_bytes_ck, ADD CONSTRAINT notification_occurrence_preparation_bytes_ck CHECK (octet_length("control"."notification_occurrence_preparation"."preparation_bytes") between 1 and 262144 and "control"."notification_occurrence_preparation"."preparation_digest"='sha256:'||encode(sha256("control"."notification_occurrence_preparation"."preparation_bytes"),'hex'));
-- migrations/postgres/control-api/0123_curved_firelord.sql 7768
ALTER TABLE control.notification_source_cursor DROP CONSTRAINT notification_cursor_position_ck, ADD CONSTRAINT notification_cursor_position_ck CHECK (("control"."notification_source_cursor"."last_sequence"=0 and "control"."notification_source_cursor"."last_event_id" is null and "control"."notification_source_cursor"."last_data_digest" is null)
    or ("control"."notification_source_cursor"."last_sequence" between 1 and 18446744073709551615 and "control"."notification_source_cursor"."last_event_id" is not null and "control"."notification_source_cursor"."last_data_digest" is not null));
-- migrations/postgres/control-api/0123_curved_firelord.sql 7545
ALTER TABLE control.notification_source_cursor DROP CONSTRAINT notification_cursor_source_ck, ADD CONSTRAINT notification_cursor_source_ck CHECK (octet_length("control"."notification_source_cursor"."source") between 1 and 2048 and octet_length("control"."notification_source_cursor"."partition") between 1 and 256);
-- migrations/postgres/control-api/0123_curved_firelord.sql 9987
ALTER TABLE control.notification_source_inbox DROP CONSTRAINT notification_inbox_source_ck, ADD CONSTRAINT notification_inbox_source_ck CHECK (octet_length("control"."notification_source_inbox"."source") between 1 and 2048 and octet_length("control"."notification_source_inbox"."partition") between 1 and 256);
-- migrations/postgres/control-api/0101_notification_endpoint_admission.sql 8462
ALTER TABLE control.notification_verification_attempt DROP CONSTRAINT notification_verification_attempt_bytes_ck, ADD CONSTRAINT notification_verification_attempt_bytes_ck CHECK (octet_length("control"."notification_verification_attempt"."challenge_bytes") between 1 and 16384
    and ("control"."notification_verification_attempt"."response_bytes" is null or octet_length("control"."notification_verification_attempt"."response_bytes") between 1 and 270336));
-- migrations/postgres/control-api/0124_careless_deathstrike.sql 2837
ALTER TABLE control.operations_generation DROP CONSTRAINT operations_generation_bytes_ck, ADD CONSTRAINT operations_generation_bytes_ck CHECK (octet_length("control"."operations_generation"."candidate_bytes") between 1 and 1048576 and "control"."operations_generation"."candidate_digest"='sha256:'||encode(sha256("control"."operations_generation"."candidate_bytes"),'hex'));
-- migrations/postgres/control-api/0124_careless_deathstrike.sql 1560
ALTER TABLE control.operations_generation_commit DROP CONSTRAINT operations_commit_sequence_ck, ADD CONSTRAINT operations_commit_sequence_ck CHECK ("control"."operations_generation_commit"."sequence" between 1 and 18446744073709551615 and "control"."operations_generation_commit"."effective_digest" ~ '^sha256:[0-9a-f]{64}$');
-- migrations/postgres/control-api/0124_careless_deathstrike.sql 3797
ALTER TABLE control.operations_installation DROP CONSTRAINT operations_installation_bytes_ck, ADD CONSTRAINT operations_installation_bytes_ck CHECK (octet_length("control"."operations_installation"."installation_bytes") between 1 and 1048576 and "control"."operations_installation"."installation_digest"='sha256:'||encode(sha256("control"."operations_installation"."installation_bytes"),'hex'));
-- migrations/postgres/control-api/0134_great_thunderbolt.sql 2379
ALTER TABLE control.operations_qualification_root DROP CONSTRAINT ops_qualification_root_ck, ADD CONSTRAINT ops_qualification_root_ck CHECK ("control"."operations_qualification_root"."root_epoch" between 1 and 18446744073709551615 and "control"."operations_qualification_root"."root_key_id"='sha256:'||encode(sha256("control"."operations_qualification_root"."root_spki"),'hex') and octet_length("control"."operations_qualification_root"."root_spki") between 1 and 256 and "control"."operations_qualification_root"."valid_from_ms">=0 and "control"."operations_qualification_root"."valid_until_ms">"control"."operations_qualification_root"."valid_from_ms" and "control"."operations_qualification_root"."valid_until_ms"<=9007199254740991 and "control"."operations_qualification_root"."policy_signer" in ('OFFLINE_TRUST_ROOT','THRESHOLD_TRUST_ROOT') and "control"."operations_qualification_root"."state" in ('ACTIVE','REVOKED') and "control"."operations_qualification_root"."authority_id" ~ '^[a-z][a-z0-9-]{2,31}$');
-- migrations/postgres/control-api/0134_great_thunderbolt.sql 4094
ALTER TABLE control.operations_qualification_state DROP CONSTRAINT ops_qualification_state_ck, ADD CONSTRAINT ops_qualification_state_ck CHECK ("control"."operations_qualification_state"."sequence" between 1 and 18446744073709551615 and "control"."operations_qualification_state"."snapshot_sequence" between 1 and 18446744073709551615 and "control"."operations_qualification_state"."valid_until_ms" between 1 and 9007199254740991 and octet_length("control"."operations_qualification_state"."custody_bytes") between 1 and 10000000 and "control"."operations_qualification_state"."custody_digest"='sha256:'||encode(sha256("control"."operations_qualification_state"."custody_bytes"),'hex') and "control"."operations_qualification_state"."keyset_digest" ~ '^sha256:[0-9a-f]{64}$' and "control"."operations_qualification_state"."revocations_digest" ~ '^sha256:[0-9a-f]{64}$');
-- migrations/postgres/control-api/0128_lucky_leader.sql 665
ALTER TABLE control.operations_secret_association DROP CONSTRAINT operations_secret_association_bytes_ck, ADD CONSTRAINT operations_secret_association_bytes_ck CHECK (octet_length("control"."operations_secret_association"."association_bytes") between 1 and 262144 and "control"."operations_secret_association"."association_digest"='sha256:'||encode(sha256("control"."operations_secret_association"."association_bytes"),'hex'));
-- migrations/postgres/control-api/0128_lucky_leader.sql 1639
ALTER TABLE control.operations_secret_observation DROP CONSTRAINT operations_secret_observation_bytes_ck, ADD CONSTRAINT operations_secret_observation_bytes_ck CHECK (octet_length("control"."operations_secret_observation"."payload") between 1 and 65536 and octet_length("control"."operations_secret_observation"."cose") between 65 and 66560 and "control"."operations_secret_observation"."source_digest"='sha256:'||encode(sha256("control"."operations_secret_observation"."cose"),'hex'));
-- migrations/postgres/identity/0198_violet_susan_delgado.sql 51917
ALTER POLICY "root_expiry_admin_outbox_source_read" ON "control"."outbox_event" TO openpc_control_owner USING (openpc.matches_participant("control"."outbox_event"."participant_id") and openpc.matches_privacy("control"."outbox_event"."privacy_domain_id")
        and openpc.current_action_intent_id()='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'
        and current_setting('openpc.local_qa_runtime',true) is not distinct from '1'
        and exists(select 1 from control.platform_recovery_enrollment source
          join control.root_expiry_recovery_case receipt on (receipt.recovery_id=source.root_expiry_recovery_id
            or exists(select 1 from jsonb_array_elements(coalesce(source.document#>'{source,ancestorReceipts}','[]'::jsonb)) declared
              where declared->>'recoveryId'=receipt.recovery_id::text
                and declared->>'enrollmentId'=receipt.enrollment_id::text
                and declared->>'activationOperationId'=receipt.operation_id::text
                and declared->>'receiptDigest'='sha256:'||encode(receipt.evidence_digest,'hex')))
            and receipt.participant_id=source.participant_id and receipt.privacy_domain_id=source.privacy_domain_id
          join control.platform_context root on root.platform_context_id=source.platform_context_id
            and root.owner_participant_id=source.participant_id and root.state='ACTIVE'
            and root.authority_epoch=source.root_epoch and root.row_version=source.root_revision
          where source.participant_id="control"."outbox_event"."participant_id" and source.privacy_domain_id="control"."outbox_event"."privacy_domain_id"
            and source.source_purpose in ('ROOT_EXPIRY_RECOVERY','ROOT_EXPIRY_RECOVERY_CONTINUATION','PENDING_ADMINISTRATION_EXPIRY_RECOVERY') and source.expired_replacement_id is null
            and source.state='ACTIVE' and source.row_version=1
            and source.document->>'schema' in ('pc.identity.platform-recovery-enrollment','pc.identity.discovery-certificate-recovery-enrollment')
            and ((source.source_purpose='ROOT_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='2')
              or (source.source_purpose='ROOT_EXPIRY_RECOVERY_CONTINUATION' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='3')
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='4' and jsonb_typeof(source.document#>'{source,pendingExpiry}')='object'))
            and source.document->>'assurance'='LOCAL_QA_VIRTUAL_AUTHENTICATOR'
            and source.valid_from<=clock_timestamp() and source.valid_until>clock_timestamp()
            and receipt.state='COMPLETED'
            and ((receipt.recovery_id=source.root_expiry_recovery_id
              and source.document#>>'{source,enrollmentId}'=receipt.enrollment_id::text
              and source.document#>>'{source,activationOperationId}'=receipt.operation_id::text
              and source.document#>>'{source,receiptDigest}'='sha256:'||encode(receipt.evidence_digest,'hex')
              and receipt.result->>'rootEpoch'=source.root_epoch::text
              and receipt.result->>'rootRevision'=source.root_revision::text
              and receipt.result->>'rootDigest'='sha256:'||encode(source.root_digest,'hex'))
            or (jsonb_array_length(source.document#>'{source,ancestorReceipts}') between 1 and 31
              and (receipt.result->>'rootEpoch')::numeric<source.root_epoch
              and exists(select 1 from jsonb_array_elements(source.document#>'{source,ancestorReceipts}') declared
                where declared->>'recoveryId'=receipt.recovery_id::text
                  and declared->>'enrollmentId'=receipt.enrollment_id::text
                  and declared->>'activationOperationId'=receipt.operation_id::text
                  and declared->>'receiptDigest'='sha256:'||encode(receipt.evidence_digest,'hex'))))
            and "control"."outbox_event"."aggregate_type"='local-root-expiry-recovery' and "control"."outbox_event"."aggregate_id"=receipt.recovery_id
          and "control"."outbox_event"."aggregate_sequence"=1 and "control"."outbox_event"."event_id"=receipt.operation_id
          and "control"."outbox_event"."event_type"='openpc.identity.local-root-expiry-recovery.completed.v1'
          and "control"."outbox_event"."payload_cbor"=receipt.evidence_cbor and "control"."outbox_event"."payload_digest"=receipt.evidence_digest
          and "control"."outbox_event"."cose_sign1"=receipt.evidence_cose));
-- migrations/postgres/identity/0049_wooden_stature.sql 8943
ALTER TABLE control.participant_bootstrap_custody DROP CONSTRAINT bootstrap_ttl_ck, ADD CONSTRAINT bootstrap_ttl_ck CHECK ("control"."participant_bootstrap_custody"."first_admin_invite_ttl_ms" between 900000 and 604800000 and "control"."participant_bootstrap_custody"."expires_at">"control"."participant_bootstrap_custody"."created_at" and "control"."participant_bootstrap_custody"."expires_at"<="control"."participant_bootstrap_custody"."created_at"+interval '7 days');
-- migrations/postgres/control-api/0235_platform_contract_catalogue.sql 665
ALTER TABLE control.platform_abi_artifact DROP CONSTRAINT platform_abi_bytes_ck, ADD CONSTRAINT platform_abi_bytes_ck CHECK (octet_length("control"."platform_abi_artifact"."canonical_abi_bytes") between 1 and 4194304
    and jsonb_typeof("control"."platform_abi_artifact"."canonical_abi")='array'
    and "control"."platform_abi_artifact"."abi_digest"='sha256:'||encode(sha256("control"."platform_abi_artifact"."canonical_abi_bytes"),'hex')
    and octet_length("control"."platform_abi_artifact"."source_document") between 1 and 4194304
    and "control"."platform_abi_artifact"."source_digest"='sha256:'||encode(sha256("control"."platform_abi_artifact"."source_document"),'hex'));
-- migrations/postgres/identity/0056_blue_inertia.sql 7130
ALTER TABLE control.platform_context DROP CONSTRAINT platform_context_epoch_ck, ADD CONSTRAINT platform_context_epoch_ck CHECK ("control"."platform_context"."authority_epoch" between 0 and 18446744073709551615 and "control"."platform_context"."row_version" between 1 and 18446744073709551615);
-- migrations/postgres/control-api/0235_platform_contract_catalogue.sql 5764
ALTER TABLE control.platform_contract DROP CONSTRAINT platform_contract_name_ck, ADD CONSTRAINT platform_contract_name_ck CHECK (length("control"."platform_contract"."display_name") between 1 and 256 and length("control"."platform_contract"."logical_name") between 1 and 256);
-- migrations/postgres/identity/0106_eminent_rachel_grey.sql 7653
ALTER TABLE control.platform_envelope_scope DROP CONSTRAINT platform_envelope_scope_bytes_ck, ADD CONSTRAINT platform_envelope_scope_bytes_ck CHECK (octet_length("control"."platform_envelope_scope"."scope_cbor") between 1 and 60000 and octet_length("control"."platform_envelope_scope"."admission_preimage") between 1 and 65536
    and octet_length("control"."platform_envelope_scope"."admission_digest")=32 and "control"."platform_envelope_scope"."admission_digest"=sha256("control"."platform_envelope_scope"."admission_preimage"));
-- migrations/postgres/identity/0125_silky_vindicator.sql 7658
ALTER TABLE control.platform_envelope_scope_successor DROP CONSTRAINT platform_scope_successor_bytes_ck, ADD CONSTRAINT platform_scope_successor_bytes_ck CHECK (octet_length("control"."platform_envelope_scope_successor"."scope_cbor") between 1 and 60000
    and octet_length("control"."platform_envelope_scope_successor"."admission_preimage") between 1 and 65536
    and octet_length("control"."platform_envelope_scope_successor"."admission_digest")=32 and "control"."platform_envelope_scope_successor"."admission_digest"=sha256("control"."platform_envelope_scope_successor"."admission_preimage")
    and octet_length("control"."platform_envelope_scope_successor"."predecessor_digest")=32);
-- migrations/postgres/identity/0125_silky_vindicator.sql 7344
ALTER TABLE control.platform_envelope_scope_successor DROP CONSTRAINT platform_scope_successor_epoch_ck, ADD CONSTRAINT platform_scope_successor_epoch_ck CHECK ("control"."platform_envelope_scope_successor"."platform_authority_epoch" between 2 and 18446744073709551615
    and "control"."platform_envelope_scope_successor"."predecessor_epoch"="control"."platform_envelope_scope_successor"."platform_authority_epoch"-1);
-- migrations/postgres/identity/0226_light_kid_colt.sql 1066
ALTER TABLE control.platform_initial_confirmation DROP CONSTRAINT platform_initial_confirmation_proof_ck, ADD CONSTRAINT platform_initial_confirmation_proof_ck CHECK (length("control"."platform_initial_confirmation"."challenge") between 32 and 256 and length("control"."platform_initial_confirmation"."assertion") between 1 and 32768);
-- migrations/postgres/identity/0250_runtime_ceiling.sql 1143
ALTER TABLE control.platform_runtime_ceiling DROP CONSTRAINT platform_runtime_ceiling_bytes_ck, ADD CONSTRAINT platform_runtime_ceiling_bytes_ck CHECK (octet_length("control"."platform_runtime_ceiling"."scope_cbor") between 1 and 60000 and octet_length("control"."platform_runtime_ceiling"."admission_cbor") between 1 and 65536 and octet_length("control"."platform_runtime_ceiling"."platform_digest")=32 and octet_length("control"."platform_runtime_ceiling"."admission_digest")=32 and "control"."platform_runtime_ceiling"."admission_digest"=sha256("control"."platform_runtime_ceiling"."admission_cbor"));
-- migrations/postgres/identity/0125_silky_vindicator.sql 9674
ALTER TABLE control.platform_scope_replacement DROP CONSTRAINT platform_scope_replacement_epoch_ck, ADD CONSTRAINT platform_scope_replacement_epoch_ck CHECK ("control"."platform_scope_replacement"."predecessor_epoch" between 1 and 18446744073709551614
    and "control"."platform_scope_replacement"."expected_root_revision" between 1 and 18446744073709551615);
-- migrations/postgres/control-api/0064_daffy_white_tiger.sql 1984
ALTER TABLE control.protected_proof_access DROP CONSTRAINT protected_proof_access_purpose_ck, ADD CONSTRAINT protected_proof_access_purpose_ck CHECK (length("control"."protected_proof_access"."purpose") between 1 and 256 and length("control"."protected_proof_access"."case_reference") between 1 and 256);
-- migrations/postgres/control-api/0072_protected_proof_custody.sql 967
ALTER TABLE control.protected_proof_checkpoint DROP CONSTRAINT protected_proof_checkpoint_size_ck, ADD CONSTRAINT protected_proof_checkpoint_size_ck CHECK ("control"."protected_proof_checkpoint"."ciphertext_bytes" between 17 and 65552 and "control"."protected_proof_checkpoint"."sink_id" ~ '^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$');
-- migrations/postgres/control-api/0064_daffy_white_tiger.sql 3317
ALTER TABLE control.protected_proof_object DROP CONSTRAINT protected_proof_object_purpose_ck, ADD CONSTRAINT protected_proof_object_purpose_ck CHECK (length("control"."protected_proof_object"."purpose") between 1 and 256 and length("control"."protected_proof_object"."case_reference") between 1 and 256 and "control"."protected_proof_object"."retain_until">"control"."protected_proof_object"."created_at");
-- migrations/postgres/control-api/0064_daffy_white_tiger.sql 3997
ALTER TABLE control.protected_proof_payload DROP CONSTRAINT protected_proof_payload_shape_ck, ADD CONSTRAINT protected_proof_payload_shape_ck CHECK (length("control"."protected_proof_payload"."key_id") between 1 and 128 and octet_length("control"."protected_proof_payload"."nonce")=12 and octet_length("control"."protected_proof_payload"."ciphertext") between 17 and 65552);
-- migrations/postgres/control-api/0164_misty_thunderball.sql 606
ALTER TABLE control.qualification_deployment_attempt DROP CONSTRAINT qualification_deployment_attempt_bytes_ck, ADD CONSTRAINT qualification_deployment_attempt_bytes_ck CHECK (octet_length("control"."qualification_deployment_attempt"."request_bytes") between 1 and 524288 and "control"."qualification_deployment_attempt"."request_digest"='sha256:'||encode(sha256("control"."qualification_deployment_attempt"."request_bytes"),'hex'));
-- migrations/postgres/control-api/0164_misty_thunderball.sql 1407
ALTER TABLE control.qualification_deployment_installation DROP CONSTRAINT qualification_deployment_installation_bytes_ck, ADD CONSTRAINT qualification_deployment_installation_bytes_ck CHECK (octet_length("control"."qualification_deployment_installation"."pins_bytes") between 1 and 65536 and "control"."qualification_deployment_installation"."pins_digest"='sha256:'||encode(sha256("control"."qualification_deployment_installation"."pins_bytes"),'hex'));
-- migrations/postgres/control-api/0164_misty_thunderball.sql 2314
ALTER TABLE control.qualification_deployment_observation DROP CONSTRAINT qualification_deployment_observation_bytes_ck, ADD CONSTRAINT qualification_deployment_observation_bytes_ck CHECK (octet_length("control"."qualification_deployment_observation"."observation_bytes") between 1 and 524288 and "control"."qualification_deployment_observation"."observation_digest"='sha256:'||encode(sha256("control"."qualification_deployment_observation"."observation_bytes"),'hex'));
-- migrations/postgres/control-api/0162_qualification_key_custody.sql 631
ALTER TABLE control.qualification_key_attempt DROP CONSTRAINT qualification_key_attempt_bytes_ck, ADD CONSTRAINT qualification_key_attempt_bytes_ck CHECK (octet_length("control"."qualification_key_attempt"."request_bytes") between 1 and 131072 and "control"."qualification_key_attempt"."request_digest"='sha256:'||encode(sha256(convert_to('pc.qualification-key-observation-request.v1','UTF8')||decode('00','hex')||"control"."qualification_key_attempt"."request_bytes"),'hex'));
-- migrations/postgres/control-api/0162_qualification_key_custody.sql 1609
ALTER TABLE control.qualification_key_installation DROP CONSTRAINT qualification_key_installation_bytes_ck, ADD CONSTRAINT qualification_key_installation_bytes_ck CHECK (octet_length("control"."qualification_key_installation"."pins_bytes") between 1 and 131072 and "control"."qualification_key_installation"."pins_digest"='sha256:'||encode(sha256("control"."qualification_key_installation"."pins_bytes"),'hex'));
-- migrations/postgres/control-api/0162_qualification_key_custody.sql 2457
ALTER TABLE control.qualification_key_observation DROP CONSTRAINT qualification_key_observation_bytes_ck, ADD CONSTRAINT qualification_key_observation_bytes_ck CHECK (octet_length("control"."qualification_key_observation"."observation_bytes") between 1 and 131072 and "control"."qualification_key_observation"."observation_digest"='sha256:'||encode(sha256("control"."qualification_key_observation"."observation_bytes"),'hex'));
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 23067
ALTER TABLE control.receipt_signing_attempt DROP CONSTRAINT receipt_attempt_payload_ck, ADD CONSTRAINT receipt_attempt_payload_ck CHECK (octet_length("control"."receipt_signing_attempt"."payload_cbor") between 1 and 65536 and octet_length("control"."receipt_signing_attempt"."payload_digest")=32 and "control"."receipt_signing_attempt"."payload_digest"=sha256("control"."receipt_signing_attempt"."payload_cbor"));
-- migrations/postgres/control-api/0055_retention_policy.sql 2360
ALTER TABLE control.retention_policy DROP CONSTRAINT retention_policy_digest_ck, ADD CONSTRAINT retention_policy_digest_ck CHECK (octet_length("control"."retention_policy"."policy_cbor") between 1 and 65536 and "control"."retention_policy"."policy_digest"='sha256:'||encode(sha256("control"."retention_policy"."policy_cbor"),'hex'));
-- migrations/postgres/control-api/0055_retention_policy.sql 1913
ALTER TABLE control.retention_policy DROP CONSTRAINT retention_policy_duration_ck, ADD CONSTRAINT retention_policy_duration_ck CHECK ("control"."retention_policy"."retention_period_ms" between 0 and 9223372036854775807 and "control"."retention_policy"."local_grace_ms" between 0 and 9223372036854775807 and "control"."retention_policy"."sink_quorum" between 0 and 8);
-- migrations/postgres/identity/0204_odd_loa.sql 14941
ALTER POLICY "root_expiry_admin_receipt_prerequisite_read" ON "control"."root_expiry_recovery_case" TO openpc_control_owner,openpc_control_platform_runtime,openpc_control_runtime USING (openpc.matches_participant("control"."root_expiry_recovery_case"."participant_id") and openpc.matches_privacy("control"."root_expiry_recovery_case"."privacy_domain_id")
      and current_setting('openpc.local_qa_runtime',true) is not distinct from '1'
      and exists(select 1 from control.platform_recovery_enrollment source
        join control.platform_recovery_case lease on lease.enrollment_id=source.enrollment_id
          and lease.participant_id=source.participant_id and lease.privacy_domain_id=source.privacy_domain_id
          and lease.enrollment_revision=source.row_version and lease.enrollment_digest=source.document_digest
        where source.participant_id="control"."root_expiry_recovery_case"."participant_id" and source.privacy_domain_id="control"."root_expiry_recovery_case"."privacy_domain_id"
          and source.source_purpose in ('ROOT_EXPIRY_RECOVERY','ROOT_EXPIRY_RECOVERY_CONTINUATION','PENDING_ADMINISTRATION_EXPIRY_RECOVERY') and source.expired_replacement_id is null
          and source.root_expiry_recovery_id is not null and source.state='ACTIVE' and source.row_version=1
          and source.document->>'schema' in ('pc.identity.platform-recovery-enrollment','pc.identity.discovery-certificate-recovery-enrollment')
          and ((source.source_purpose='ROOT_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='2')
              or (source.source_purpose='ROOT_EXPIRY_RECOVERY_CONTINUATION' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='3')
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='4' and jsonb_typeof(source.document#>'{source,pendingExpiry}')='object')) and source.document->>'assurance'='LOCAL_QA_VIRTUAL_AUTHENTICATOR'
          and source.valid_from<=clock_timestamp() and source.valid_until>clock_timestamp()
          and ((source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY')=(lease.intent ? 'pendingExpiry'))
          and (source.source_purpose<>'PENDING_ADMINISTRATION_EXPIRY_RECOVERY'
            or lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}')
          and ((source.document->>'schema'='pc.identity.platform-recovery-enrollment'
            and lease.intent->>'schema'='pc.identity.platform-recovery-intent'
            and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
              or (source.document->>'schemaVersion'='3' and lease.intent ? 'continuation'
                and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'))
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='4'
                and lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}'
                and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
                  or (lease.intent ? 'approvalContinuation'
                    and openpc.current_action_intent_id()='ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1')))))
            or (source.document->>'schema'='pc.identity.discovery-certificate-recovery-enrollment'
              and lease.intent->>'schema'='pc.identity.discovery-certificate-recovery-intent'
              and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
              and (openpc.current_action_intent_id()<>'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'
                or lease.intent->>'schemaVersion'='2')))
          and lease.state='ACTIVE'
          and lease.valid_from<=clock_timestamp() and lease.valid_until>clock_timestamp()
          and lease.activation_operation_id is not null and lease.activation_evidence_cbor is not null
          and lease.activation_evidence_digest is not null and lease.activation_cose is not null
          and jsonb_typeof(lease.lease_bindings)='array' and jsonb_array_length(lease.lease_bindings)=2
          and (
        source.root_expiry_recovery_id="control"."root_expiry_recovery_case"."recovery_id" and "control"."root_expiry_recovery_case"."state"='COMPLETED'
        and source.document#>>'{source,enrollmentId}'="control"."root_expiry_recovery_case"."enrollment_id"::text
        and source.document#>>'{source,activationOperationId}'="control"."root_expiry_recovery_case"."operation_id"::text
        and source.document#>>'{source,receiptDigest}'='sha256:'||encode("control"."root_expiry_recovery_case"."evidence_digest",'hex')
    or (jsonb_array_length(source.document#>'{source,ancestorReceipts}') between 1 and 31
      and exists(select 1 from jsonb_array_elements(source.document#>'{source,ancestorReceipts}') declared
        where declared->>'recoveryId'="control"."root_expiry_recovery_case"."recovery_id"::text and "control"."root_expiry_recovery_case"."state"='COMPLETED'
          and declared->>'enrollmentId'="control"."root_expiry_recovery_case"."enrollment_id"::text
          and declared->>'activationOperationId'="control"."root_expiry_recovery_case"."operation_id"::text
          and declared->>'receiptDigest'='sha256:'||encode("control"."root_expiry_recovery_case"."evidence_digest",'hex'))))));
-- migrations/postgres/identity/0204_odd_loa.sql 22217
ALTER POLICY "root_expiry_admin_receipt_prerequisite_read" ON "control"."root_expiry_recovery_enrollment" TO openpc_control_owner,openpc_control_platform_runtime,openpc_control_runtime USING (openpc.matches_participant("control"."root_expiry_recovery_enrollment"."participant_id") and openpc.matches_privacy("control"."root_expiry_recovery_enrollment"."privacy_domain_id")
      and current_setting('openpc.local_qa_runtime',true) is not distinct from '1'
      and exists(select 1 from control.platform_recovery_enrollment source
        join control.platform_recovery_case lease on lease.enrollment_id=source.enrollment_id
          and lease.participant_id=source.participant_id and lease.privacy_domain_id=source.privacy_domain_id
          and lease.enrollment_revision=source.row_version and lease.enrollment_digest=source.document_digest
        where source.participant_id="control"."root_expiry_recovery_enrollment"."participant_id" and source.privacy_domain_id="control"."root_expiry_recovery_enrollment"."privacy_domain_id"
          and source.source_purpose in ('ROOT_EXPIRY_RECOVERY','ROOT_EXPIRY_RECOVERY_CONTINUATION','PENDING_ADMINISTRATION_EXPIRY_RECOVERY') and source.expired_replacement_id is null
          and source.root_expiry_recovery_id is not null and source.state='ACTIVE' and source.row_version=1
          and source.document->>'schema' in ('pc.identity.platform-recovery-enrollment','pc.identity.discovery-certificate-recovery-enrollment')
          and ((source.source_purpose='ROOT_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='2')
              or (source.source_purpose='ROOT_EXPIRY_RECOVERY_CONTINUATION' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='3')
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='4' and jsonb_typeof(source.document#>'{source,pendingExpiry}')='object')) and source.document->>'assurance'='LOCAL_QA_VIRTUAL_AUTHENTICATOR'
          and source.valid_from<=clock_timestamp() and source.valid_until>clock_timestamp()
          and ((source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY')=(lease.intent ? 'pendingExpiry'))
          and (source.source_purpose<>'PENDING_ADMINISTRATION_EXPIRY_RECOVERY'
            or lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}')
          and ((source.document->>'schema'='pc.identity.platform-recovery-enrollment'
            and lease.intent->>'schema'='pc.identity.platform-recovery-intent'
            and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
              or (source.document->>'schemaVersion'='3' and lease.intent ? 'continuation'
                and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'))
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='4'
                and lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}'
                and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
                  or (lease.intent ? 'approvalContinuation'
                    and openpc.current_action_intent_id()='ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1')))))
            or (source.document->>'schema'='pc.identity.discovery-certificate-recovery-enrollment'
              and lease.intent->>'schema'='pc.identity.discovery-certificate-recovery-intent'
              and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
              and (openpc.current_action_intent_id()<>'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'
                or lease.intent->>'schemaVersion'='2')))
          and lease.state='ACTIVE'
          and lease.valid_from<=clock_timestamp() and lease.valid_until>clock_timestamp()
          and lease.activation_operation_id is not null and lease.activation_evidence_cbor is not null
          and lease.activation_evidence_digest is not null and lease.activation_cose is not null
          and jsonb_typeof(lease.lease_bindings)='array' and jsonb_array_length(lease.lease_bindings)=2
          and (
        source.document#>>'{source,enrollmentId}'="control"."root_expiry_recovery_enrollment"."enrollment_id"::text
    or (jsonb_array_length(source.document#>'{source,ancestorReceipts}') between 1 and 31
      and exists(select 1 from jsonb_array_elements(source.document#>'{source,ancestorReceipts}') declared
        where declared->>'enrollmentId'="control"."root_expiry_recovery_enrollment"."enrollment_id"::text)))));
-- migrations/postgres/identity/0204_odd_loa.sql 36983
ALTER POLICY "root_expiry_admin_receipt_prerequisite_read" ON "control"."root_expiry_recovery_scope" TO openpc_control_owner,openpc_control_platform_runtime,openpc_control_runtime USING (openpc.matches_participant("control"."root_expiry_recovery_scope"."owner_participant_id") and openpc.matches_privacy("control"."root_expiry_recovery_scope"."installation_privacy_domain_id")
      and current_setting('openpc.local_qa_runtime',true) is not distinct from '1'
      and exists(select 1 from control.platform_recovery_enrollment source
        join control.platform_recovery_case lease on lease.enrollment_id=source.enrollment_id
          and lease.participant_id=source.participant_id and lease.privacy_domain_id=source.privacy_domain_id
          and lease.enrollment_revision=source.row_version and lease.enrollment_digest=source.document_digest
        where source.participant_id="control"."root_expiry_recovery_scope"."owner_participant_id" and source.privacy_domain_id="control"."root_expiry_recovery_scope"."installation_privacy_domain_id"
          and source.source_purpose in ('ROOT_EXPIRY_RECOVERY','ROOT_EXPIRY_RECOVERY_CONTINUATION','PENDING_ADMINISTRATION_EXPIRY_RECOVERY') and source.expired_replacement_id is null
          and source.root_expiry_recovery_id is not null and source.state='ACTIVE' and source.row_version=1
          and source.document->>'schema' in ('pc.identity.platform-recovery-enrollment','pc.identity.discovery-certificate-recovery-enrollment')
          and ((source.source_purpose='ROOT_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='2')
              or (source.source_purpose='ROOT_EXPIRY_RECOVERY_CONTINUATION' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='3')
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schema'='pc.identity.platform-recovery-enrollment' and source.document->>'schemaVersion'='4' and jsonb_typeof(source.document#>'{source,pendingExpiry}')='object')) and source.document->>'assurance'='LOCAL_QA_VIRTUAL_AUTHENTICATOR'
          and source.valid_from<=clock_timestamp() and source.valid_until>clock_timestamp()
          and ((source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY')=(lease.intent ? 'pendingExpiry'))
          and (source.source_purpose<>'PENDING_ADMINISTRATION_EXPIRY_RECOVERY'
            or lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}')
          and ((source.document->>'schema'='pc.identity.platform-recovery-enrollment'
            and lease.intent->>'schema'='pc.identity.platform-recovery-intent'
            and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
              or (source.document->>'schemaVersion'='3' and lease.intent ? 'continuation'
                and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'))
              or (source.source_purpose='PENDING_ADMINISTRATION_EXPIRY_RECOVERY' and source.document->>'schemaVersion'='4'
                and lease.intent->'pendingExpiry'=source.document#>'{source,pendingExpiry}'
                and (openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1', 'ACT-PARTICIPANT_CREATE_MEMBER-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
                  or (lease.intent ? 'approvalContinuation'
                    and openpc.current_action_intent_id()='ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1')))))
            or (source.document->>'schema'='pc.identity.discovery-certificate-recovery-enrollment'
              and lease.intent->>'schema'='pc.identity.discovery-certificate-recovery-intent'
              and openpc.current_action_intent_id() in ('ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1', 'ACT-IDENTITY_CREATE_SESSION-V1', 'ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_UPDATE_STEP_UP-V1', 'ACT-OPERATIONS_READ_OPERATION-V1', 'ACT-PARTICIPANTS_READ_RESOURCE-V1', 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1', 'ACT-POLICY_APPROVE_REQUEST-V1', 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1')
              and (openpc.current_action_intent_id()<>'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1'
                or lease.intent->>'schemaVersion'='2')))
          and lease.state='ACTIVE'
          and lease.valid_from<=clock_timestamp() and lease.valid_until>clock_timestamp()
          and lease.activation_operation_id is not null and lease.activation_evidence_cbor is not null
          and lease.activation_evidence_digest is not null and lease.activation_cose is not null
          and jsonb_typeof(lease.lease_bindings)='array' and jsonb_array_length(lease.lease_bindings)=2
          and (
        source.root_expiry_recovery_id="control"."root_expiry_recovery_scope"."recovery_id" and source.platform_context_id="control"."root_expiry_recovery_scope"."platform_context_id"
        and source.root_epoch="control"."root_expiry_recovery_scope"."platform_authority_epoch" and source.root_digest="control"."root_expiry_recovery_scope"."admission_digest"
        and source.document#>>'{source,activationOperationId}'="control"."root_expiry_recovery_scope"."activation_operation_id"::text
    or (jsonb_array_length(source.document#>'{source,ancestorReceipts}') between 1 and 31
      and exists(select 1 from jsonb_array_elements(source.document#>'{source,ancestorReceipts}') declared
        where declared->>'recoveryId'="control"."root_expiry_recovery_scope"."recovery_id"::text and source.platform_context_id="control"."root_expiry_recovery_scope"."platform_context_id"
          and "control"."root_expiry_recovery_scope"."platform_authority_epoch"<source.root_epoch
          and declared->>'activationOperationId'="control"."root_expiry_recovery_scope"."activation_operation_id"::text)))));
-- migrations/postgres/identity/0151_typical_karen_page.sql 16742
ALTER TABLE control.root_expiry_recovery_scope DROP CONSTRAINT root_expiry_scope_bytes_ck, ADD CONSTRAINT root_expiry_scope_bytes_ck CHECK (octet_length("control"."root_expiry_recovery_scope"."scope_cbor") between 1 and 60000 and octet_length("control"."root_expiry_recovery_scope"."admission_preimage") between 1 and 65536 and octet_length("control"."root_expiry_recovery_scope"."admission_digest")=32 and "control"."root_expiry_recovery_scope"."admission_digest"=sha256("control"."root_expiry_recovery_scope"."admission_preimage") and octet_length("control"."root_expiry_recovery_scope"."enrollment_digest")=32 and octet_length("control"."root_expiry_recovery_scope"."intent_digest")=32 and octet_length("control"."root_expiry_recovery_scope"."predecessor_digest")=32);
-- migrations/postgres/identity/0151_typical_karen_page.sql 16460
ALTER TABLE control.root_expiry_recovery_scope DROP CONSTRAINT root_expiry_scope_epoch_ck, ADD CONSTRAINT root_expiry_scope_epoch_ck CHECK ("control"."root_expiry_recovery_scope"."platform_authority_epoch" between 2 and 18446744073709551615 and "control"."root_expiry_recovery_scope"."predecessor_epoch"="control"."root_expiry_recovery_scope"."platform_authority_epoch"-1);
-- migrations/postgres/control-api/0171_runtime_artifact_source_custody.sql 871
ALTER TABLE control.runtime_artifact_source_denial DROP CONSTRAINT runtime_artifact_source_denial_wire_ck, ADD CONSTRAINT runtime_artifact_source_denial_wire_ck CHECK ("control"."runtime_artifact_source_denial"."sequence" between 1 and 4096 and octet_length("control"."runtime_artifact_source_denial"."signed_denial") between 1 and 8192 and "control"."runtime_artifact_source_denial"."denial_digest"=sha256("control"."runtime_artifact_source_denial"."signed_denial") and octet_length("control"."runtime_artifact_source_denial"."verification_nonce")=32 and octet_length("control"."runtime_artifact_source_denial"."verification_mac")=32 and (("control"."runtime_artifact_source_denial"."sequence"=1 and "control"."runtime_artifact_source_denial"."previous_denial_digest" is null) or ("control"."runtime_artifact_source_denial"."sequence">1 and octet_length("control"."runtime_artifact_source_denial"."previous_denial_digest")=32)));
-- migrations/postgres/control-api/0039_flimsy_zeigeist.sql 752
ALTER TABLE control.runtime_configuration_input DROP CONSTRAINT runtime_configuration_input_bytes_ck, ADD CONSTRAINT runtime_configuration_input_bytes_ck CHECK (octet_length("control"."runtime_configuration_input"."configuration_cbor") between 1 and 4194304 and "control"."runtime_configuration_input"."configuration_digest"=sha256("control"."runtime_configuration_input"."configuration_cbor"));
-- migrations/postgres/control-api/0207_ptv_data_refresh.sql 2066
ALTER TABLE control.runtime_data_refresh_observation DROP CONSTRAINT runtime_data_refresh_custody_size_ck, ADD CONSTRAINT runtime_data_refresh_custody_size_ck CHECK (octet_length("control"."runtime_data_refresh_observation"."signed_capsule") between 1 and 1049600
          and octet_length("control"."runtime_data_refresh_observation"."activation_token") between 1 and 8192
          and octet_length("control"."runtime_data_refresh_observation"."activation_receipt") between 1 and 8192
          and octet_length("control"."runtime_data_refresh_observation"."lineage_cbor") between 1 and 1057792
          and jsonb_typeof("control"."runtime_data_refresh_observation"."source_proof")='object'
          and octet_length("control"."runtime_data_refresh_observation"."source_proof"::text)<=32768);
-- migrations/postgres/control-api/0207_ptv_data_refresh.sql 1284
ALTER TABLE control.runtime_data_refresh_observation DROP CONSTRAINT runtime_data_refresh_identity_ck, ADD CONSTRAINT runtime_data_refresh_identity_ck CHECK ("control"."runtime_data_refresh_observation"."capsule_generation" between 1 and 18446744073709551615
          and "control"."runtime_data_refresh_observation"."capsule_valid_until_ns" between 1 and 18446744073709551615
          and "control"."runtime_data_refresh_observation"."capsule_digest" ~ '^sha256:[0-9a-f]{64}$'
          and "control"."runtime_data_refresh_observation"."predecessor_digest" ~ '^sha256:[0-9a-f]{64}$'
          and "control"."runtime_data_refresh_observation"."xds_version_digest" ~ '^sha256:[0-9a-f]{64}$'
          and octet_length("control"."runtime_data_refresh_observation"."identity_manifest_digest")=32 and octet_length("control"."runtime_data_refresh_observation"."ptv_index_digest")=32);
-- migrations/postgres/control-api/0148_runtime_target_disposition.sql 668
ALTER TABLE control.runtime_target_disposition_acknowledgement DROP CONSTRAINT runtime_target_disposition_ack_ck, ADD CONSTRAINT runtime_target_disposition_ack_ck CHECK (octet_length("control"."runtime_target_disposition_acknowledgement"."signed_acknowledgement") between 1 and 65536 and "control"."runtime_target_disposition_acknowledgement"."acknowledgement_digest"='sha256:'||encode(sha256("control"."runtime_target_disposition_acknowledgement"."signed_acknowledgement"),'hex') and jsonb_typeof("control"."runtime_target_disposition_acknowledgement"."claims")='object');
-- migrations/postgres/control-api/0148_runtime_target_disposition.sql 3766
ALTER TABLE control.runtime_target_disposition_delivery DROP CONSTRAINT runtime_target_disposition_delivery_ck, ADD CONSTRAINT runtime_target_disposition_delivery_ck CHECK (octet_length("control"."runtime_target_disposition_delivery"."signed_delivery") between 1 and 65536 and "control"."runtime_target_disposition_delivery"."delivery_digest"='sha256:'||encode(sha256("control"."runtime_target_disposition_delivery"."signed_delivery"),'hex') and jsonb_typeof("control"."runtime_target_disposition_delivery"."claims")='object');
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 26124
ALTER TABLE control.signing_continuation DROP CONSTRAINT signing_continuation_digest_ck, ADD CONSTRAINT signing_continuation_digest_ck CHECK (octet_length("control"."signing_continuation"."context_preimage") between 2 and 16384 and octet_length("control"."signing_continuation"."context_digest")=32
  and "control"."signing_continuation"."context_digest"=sha256("control"."signing_continuation"."context_preimage") and octet_length("control"."signing_continuation"."assertion_digest")=32 and octet_length("control"."signing_continuation"."issuer_key_digest")=32);
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 21166
ALTER TABLE control.signing_rotation_attestation DROP CONSTRAINT signing_attestation_payload_ck, ADD CONSTRAINT signing_attestation_payload_ck CHECK (octet_length("control"."signing_rotation_attestation"."receipt_cbor") between 1 and 65536 and octet_length("control"."signing_rotation_attestation"."authority_snapshot") between 2 and 65536 and octet_length("control"."signing_rotation_attestation"."signer_trust_digest")=32);
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 13503
ALTER TABLE control.signing_rotation_command DROP CONSTRAINT signing_command_authorization_ck, ADD CONSTRAINT signing_command_authorization_ck CHECK (octet_length("control"."signing_rotation_command"."authorization_snapshot") between 2 and 65536 and "control"."signing_rotation_command"."authorization_snapshot_digest"=sha256("control"."signing_rotation_command"."authorization_snapshot") and octet_length("control"."signing_rotation_command"."authorization_snapshot_digest")=32);
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 17892
ALTER TABLE control.signing_rotation_history DROP CONSTRAINT signing_history_digest_ck, ADD CONSTRAINT signing_history_digest_ck CHECK (octet_length("control"."signing_rotation_history"."history_preimage") between 2 and 262144 and "control"."signing_rotation_history"."history_digest"=sha256("control"."signing_rotation_history"."history_preimage") and octet_length("control"."signing_rotation_history"."history_digest")=32);
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 24802
ALTER TABLE control.signing_rotation_observation DROP CONSTRAINT signing_observation_digest_ck, ADD CONSTRAINT signing_observation_digest_ck CHECK (octet_length("control"."signing_rotation_observation"."observation_preimage") between 2 and 4096 and "control"."signing_rotation_observation"."observation_digest"=sha256("control"."signing_rotation_observation"."observation_preimage") and octet_length("control"."signing_rotation_observation"."observation_digest")=32);
-- migrations/postgres/identity/0019_yummy_rocket_racer.sql 29385
ALTER TABLE control.signing_rotation_operation_evidence DROP CONSTRAINT signing_operation_evidence_digest_ck, ADD CONSTRAINT signing_operation_evidence_digest_ck CHECK (octet_length("control"."signing_rotation_operation_evidence"."preimage") between 2 and 262144 and "control"."signing_rotation_operation_evidence"."digest"=sha256("control"."signing_rotation_operation_evidence"."preimage") and octet_length("control"."signing_rotation_operation_evidence"."digest")=32 and "control"."signing_rotation_operation_evidence"."recorded_at_ns">0);
-- migrations/postgres/control-api/0087_store_retirement_admission.sql 2234
ALTER TABLE control.store_retirement_admission DROP CONSTRAINT store_retirement_admission_revision_ck, ADD CONSTRAINT store_retirement_admission_revision_ck CHECK ("control"."store_retirement_admission"."lifecycle_revision" between 1 and 9223372036854775807 and "control"."store_retirement_admission"."revision"=1 and "control"."store_retirement_admission"."previous_attempt_id" is distinct from "control"."store_retirement_admission"."attempt_id" and "control"."store_retirement_admission"."dispatch_not_after_ms">floor(extract(epoch from "control"."store_retirement_admission"."admitted_at")*1000) and "control"."store_retirement_admission"."dispatch_not_after_ms"<=floor(extract(epoch from "control"."store_retirement_admission"."admitted_at")*1000)+60000);
-- migrations/postgres/control-api/0087_store_retirement_admission.sql 1588
ALTER TABLE control.store_retirement_admission DROP CONSTRAINT store_retirement_admission_wire_ck, ADD CONSTRAINT store_retirement_admission_wire_ck CHECK (octet_length("control"."store_retirement_admission"."attempt_wire") between 1 and 1048576 and "control"."store_retirement_admission"."attempt_digest" ~ '^[0-9a-f]{64}$' and "control"."store_retirement_admission"."selection_digest" ~ '^[0-9a-f]{64}$');
-- migrations/postgres/control-api/0087_store_retirement_admission.sql 3630
ALTER TABLE control.store_retirement_cancellation DROP CONSTRAINT store_retirement_cancellation_binding_ck, ADD CONSTRAINT store_retirement_cancellation_binding_ck CHECK ("control"."store_retirement_cancellation"."lifecycle_revision" between 1 and 9223372036854775807 and "control"."store_retirement_cancellation"."committed_digest" ~ '^[0-9a-f]{64}$' and jsonb_typeof("control"."store_retirement_cancellation"."cause")='object' and octet_length("control"."store_retirement_cancellation"."cause"::text) between 1 and 8192);
-- migrations/postgres/control-api/0087_store_retirement_admission.sql 6827
ALTER TABLE control.store_retirement_host DROP CONSTRAINT store_retirement_host_validity_ck, ADD CONSTRAINT store_retirement_host_validity_ck CHECK ("control"."store_retirement_host"."workload_credential_epoch" between 0 and 18446744073709551615 and "control"."store_retirement_host"."valid_from_ms">=0 and "control"."store_retirement_host"."valid_until_ms">"control"."store_retirement_host"."valid_from_ms" and "control"."store_retirement_host"."valid_until_ms"<=9223372036854775807);
-- migrations/postgres/identity/0168_next_giant_girl.sql 7396
ALTER TABLE control.workload_credential_family DROP CONSTRAINT wr_family_bounds_ck, ADD CONSTRAINT wr_family_bounds_ck CHECK ("control"."workload_credential_family"."generation" between 1 and 18446744073709551615 and "control"."workload_credential_family"."instance_generation" between 1 and 18446744073709551615 and "control"."workload_credential_family"."security_epoch" between 0 and 18446744073709551615 and "control"."workload_credential_family"."row_version" between 1 and 18446744073709551615 and octet_length("control"."workload_credential_family"."current_fingerprint")=32 and "control"."workload_credential_family"."state" in ('ACTIVE','REVOKED','TERMINATED'));
-- migrations/postgres/identity/0168_next_giant_girl.sql 8851
ALTER TABLE control.workload_renewal_attempt DROP CONSTRAINT wr_attempt_bounds_ck, ADD CONSTRAINT wr_attempt_bounds_ck CHECK ("control"."workload_renewal_attempt"."lease_fence" between 1 and 18446744073709551615 and "control"."workload_renewal_attempt"."provider_timeout_ms" between 1 and 60000 and length("control"."workload_renewal_attempt"."worker_id") between 1 and 160 and "control"."workload_renewal_attempt"."lease_expires_at">"control"."workload_renewal_attempt"."claimed_at");
-- migrations/postgres/identity/0168_next_giant_girl.sql 14706
ALTER TABLE control.workload_renewal_intent DROP CONSTRAINT wr_intent_attestation_ck, ADD CONSTRAINT wr_intent_attestation_ck CHECK (octet_length("control"."workload_renewal_intent"."attestation_evidence") between 1 and 65536 and "control"."workload_renewal_intent"."renewal_deadline">"control"."workload_renewal_intent"."created_at");
-- migrations/postgres/identity/0170_remarkable_star_brand.sql 21095
ALTER TABLE control.workload_renewal_policy DROP CONSTRAINT wr_policy_bounds_ck, ADD CONSTRAINT wr_policy_bounds_ck CHECK ("control"."workload_renewal_policy"."revision" between 1 and 18446744073709551615 and "control"."workload_renewal_policy"."valid_until">"control"."workload_renewal_policy"."valid_from" and "control"."workload_renewal_policy"."state" in ('ACTIVE','SUSPENDED','REVOKED') and jsonb_typeof("control"."workload_renewal_policy"."business_ancestors")='array' and jsonb_array_length("control"."workload_renewal_policy"."business_ancestors") between 1 and 64);
-- migrations/postgres/identity/0170_remarkable_star_brand.sql 20692
ALTER TABLE control.workload_renewal_policy DROP CONSTRAINT wr_policy_definition_ck, ADD CONSTRAINT wr_policy_definition_ck CHECK (octet_length("control"."workload_renewal_policy"."definition_canonical") between 1 and 65536 and "control"."workload_renewal_policy"."digest"=sha256("control"."workload_renewal_policy"."definition_canonical") and jsonb_typeof("control"."workload_renewal_policy"."definition")='object');
-- migrations/postgres/identity/0170_remarkable_star_brand.sql 6921
ALTER TABLE control.workload_renewal_policy_head DROP CONSTRAINT wr_policy_head_bounds_ck, ADD CONSTRAINT wr_policy_head_bounds_ck CHECK ("control"."workload_renewal_policy_head"."current_revision" between 1 and 18446744073709551615 and "control"."workload_renewal_policy_head"."row_version" between 1 and 18446744073709551615 and "control"."workload_renewal_policy_head"."state" in ('ACTIVE','SUSPENDED','REVOKED'));
-- migrations/postgres/identity/0171_wise_swordsman.sql 7384
ALTER TABLE control.workload_renewal_signing_grant DROP CONSTRAINT wr_signing_grant_security_ck, ADD CONSTRAINT wr_signing_grant_security_ck CHECK ("control"."workload_renewal_signing_grant"."family_security_epoch" between 0 and 18446744073709551615
    and "control"."workload_renewal_signing_grant"."participant_security_invalidation_epoch" between 0 and 18446744073709551615
    and "control"."workload_renewal_signing_grant"."key_security_generation" between 1 and 18446744073709551615
    and octet_length("control"."workload_renewal_signing_grant"."provider_qualification_digest")=32);
