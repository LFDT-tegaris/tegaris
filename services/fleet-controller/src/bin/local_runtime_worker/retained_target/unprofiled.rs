//! Terminal no-effect custody for the existing unprofiled configuration owner.
use super::*;

pub(super) async fn failed_work(
    tx: &mut Transaction<'_, Postgres>,
    current: &ClaimedWork,
    old_work: Option<&str>,
) -> WorkerResult<String> {
    let rows = sqlx::query(r#"select old.configuration_work_id::text
      from control.configuration_work old
      join control.runtime_configuration_generation prior
       on prior.participant_id=old.participant_id and prior.privacy_domain_id=old.privacy_domain_id
        and prior.runtime_configuration_generation_id=old.runtime_configuration_generation_id
      join control.runtime_configuration_generation desired
       on desired.participant_id=prior.participant_id and desired.privacy_domain_id=prior.privacy_domain_id
        and desired.runtime_configuration_generation_id=$1::text::uuid
      where old.configuration_work_id=$2::text::uuid
       and old.participant_id=$3::text::uuid and old.privacy_domain_id=$4::text::uuid
       and old.runtime_target_id=$5::text::uuid and old.resource_id=old.runtime_target_id
       and old.configuration_work_id<>$6::text::uuid and old.work_kind='RUNTIME_ACTIVATION'
       and prior.runtime_target_id=old.runtime_target_id and desired.runtime_target_id=old.runtime_target_id
       and prior.cigl_profile_selection is null and desired.cigl_profile_selection is null
       and prior.state='FAILED' and prior.activated_at is null and desired.state='ACTIVATING'
       and prior.predecessor_digest=desired.predecessor_digest
       and prior.policy_generation_digest=desired.policy_generation_digest
       and prior.generation_digest=desired.generation_digest
       and old.generation_digest=prior.generation_digest and old.input_digest=prior.generation_digest
       and old.predecessor_digest=prior.predecessor_digest
       and old.policy_generation_digest=prior.policy_generation_digest and old.configuration_digest=$7
       and old.state='FAILED' and old.execution_started_at is null and old.execution_attempt_id is null
       and old.lease_owner is null and old.lease_until is null and old.reconcile_after is null
       and old.completed_at is not null and old.last_error_code is not null and old.result_event_id is not null
       and old.result_receipt=(jsonb_build_object('errorCode',old.last_error_code,
        'resourceId',old.resource_id::text,'terminal',true,'workKind','RUNTIME_ACTIVATION') || CASE
         WHEN old.last_error_code='PC-DATA-6007'
          AND old.result_receipt->>'reason'='original_configuration_deselected_before_execution'
         THEN jsonb_build_object('reason','original_configuration_deselected_before_execution')
         ELSE '{}'::jsonb END)
       and old.result_receipt_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(old.result_receipt),'UTF8')),'hex')
       and not exists(select 1 from control.runtime_activation_observation o
        where o.configuration_work_id=old.configuration_work_id or o.runtime_configuration_generation_id=prior.runtime_configuration_generation_id)
       and exists(select 1 from control.outbox_event e
        join control.mutation_evidence a on a.participant_id=e.participant_id
         and a.privacy_domain_id=e.privacy_domain_id and a.operation_id=old.operation_id
         and a.aggregate_id=old.resource_id and a.action_intent_id='ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1'
         and a.catalog_operation_id='CFG-OP-UPDATE-RUNTIME-TARGET'
        join control.idempotency_record i on i.participant_id=a.participant_id
         and i.privacy_domain_id=a.privacy_domain_id and i.operation_id=a.operation_id
         and i.input_digest=a.candidate_digest and i.terminal_state='COMMITTED'
         and i.result_payload->>'state'='FAILED' and i.result_payload->>'truthState'='FAILED'
        where e.participant_id=old.participant_id and e.privacy_domain_id=old.privacy_domain_id
         and e.event_id=old.result_event_id and e.aggregate_id=old.resource_id
         and e.aggregate_type='runtime-targets' and e.event_type='runtime-target.activation-failed.v1'
         and e.payload_cbor=convert_to(openpc.signing_canonical_json(old.result_receipt),'UTF8')
         and e.payload_digest=sha256(e.payload_cbor) and e.cose_sign1=a.cose_sign1
         and octet_length(a.cose_sign1)>0 and a.evidence_digest=sha256(a.evidence_cbor))
      for share of old,prior nowait"#)
        .bind(&current.generation_id).bind(old_work)
        .bind(&current.participant_id).bind(&current.privacy_domain_id).bind(&current.target_id)
        .bind(&current.work_id).bind(format!("sha256:{}",current.configuration_digest.as_str()))
        .fetch_all(&mut **tx).await.map_err(|error| {
            eprintln!("{}", serde_json::json!({"event":"unprofiled_suspension_read_failed",
                "workId":current.work_id,"originalWorkId":old_work,
                "sqlState":error.as_database_error().and_then(|e| e.code()).map(|code| code.into_owned())}));
            "unprofiled suspension evidence unavailable"
        })?;
    if rows.len() != 1 {
        eprintln!("{}", serde_json::json!({"event":"unprofiled_suspension_rejected",
            "workId":current.work_id,"originalWorkId":old_work,"matchedRows":rows.len()}));
        return Err("unprofiled suspension evidence rejected".into());
    }
    rows[0].try_get("configuration_work_id")
        .map_err(|_| "unprofiled suspension identity rejected".into())
}
