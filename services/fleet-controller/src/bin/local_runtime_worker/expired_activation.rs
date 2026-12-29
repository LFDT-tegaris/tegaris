//! Terminal historical settlement of a native effect never confirmed for serving.
use super::*;
#[path = "expired_activation/withdrawal.rs"]
mod withdrawal;
pub(super) const SUPERSEDED: &str = "unconfirmed activation Identity superseded";
pub(super) const UNDELIVERED: &str = "unconfirmed activation has no delivery";

// A newly claimed reconciliation cannot recover a previous signer's permit.
// Check the exact head again under the disposition fence before settlement.
pub(super) async fn undelivered(
    tx: &mut Transaction<'_, Postgres>,
    work: &ClaimedWork,
) -> WorkerResult<Option<(i64, String)>> {
    if !work.reconcile_only {
        return Ok(None);
    }
    sqlx::query_as(r#"select h.revision::bigint, h.admission_digest from (
        select * from control.runtime_target_disposition_admission
        where participant_id=openpc.current_participant_id() and privacy_domain_id=openpc.current_privacy_domain_id()
          and runtime_target_id=$1::text::uuid order by revision desc limit 1) h
        where h.binding->>'action'='ConfirmActivation'
          and h.binding->'cause'->>'execution_attempt_id'=$4
          and openpc.runtime_activation_withdrawn(h.runtime_target_id,$2::text::uuid,$3::text::uuid)"#)
        .bind(&work.target_id).bind(&work.work_id).bind(&work.operation_id).bind(&work.execution_attempt_id)
        .fetch_optional(&mut **tx).await
        .map_err(|error| owned_transaction_error_at(error, "unconfirmed activation head unavailable"))
}
pub(super) async fn settle(pool: &PgPool, config: &Config, work: &ClaimedWork) -> WorkerResult<()> {
    let retained = retained_target::read(config, work)
        .map_err(|_| "expired original journal rejected")?
        .ok_or("expired original effect missing")?;
    let fleet = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "expired original trust rejected")?;
    let agent = RuntimeWireSigner::from_secret_bytes(config.agent_key)
        .map_err(|_| "expired receipt trust rejected")?;
    let token = fleet
        .verifier()
        .verify_activation_token(&retained.activation_token)
        .map_err(|_| "expired original token rejected")?;
    let receipt = agent
        .verifier()
        .verify_receipt(&retained.activation_receipt)
        .map_err(|_| "expired original receipt rejected")?;
    let actual = retained
        .capsule
        .digest()
        .map_err(|_| "expired capsule rejected")?;
    let expired = cigl_activation::recovered_activation_expired(
        work,
        &retained.capsule,
        &token,
        &receipt,
        &actual,
        now_ms()?.saturating_mul(1_000_000),
    )?;
    let mut tx = result_transaction(pool, config, "RUNTIME_ACTIVATION").await?;
    // Serialize settlement against new disposition admissions, then recheck
    // both the current head and the exact signed local/Control denial below.
    let locked: bool = sqlx::query_scalar(
        "select pg_try_advisory_xact_lock(hashtextextended('runtime-target-disposition:'||$1||':'||$2||':'||$3,0))"
    ).bind(&work.participant_id).bind(&work.privacy_domain_id).bind(&work.target_id)
     .fetch_one(&mut *tx).await.map_err(|_| RUNTIME_ARTIFACT_BUSY)?;
    if !locked {
        return Err(RUNTIME_ARTIFACT_BUSY.into());
    }
    let superseded =
        identity_publication::superseded_while_withdrawn(&mut tx, work, &retained.capsule).await?;
    let pending = undelivered(&mut tx, work).await?;
    let fenced = superseded || pending.is_some();
    if !expired && (!fenced || retained.disposition.is_none()) {
        return Err("historical settlement requires expired or fenced custody".into());
    }
    let result: WorkerResult<Digest> = async {
    if let Err(error) =
        withdrawal::verify(&mut tx, config, work, retained.disposition.as_ref(), pending.as_ref()).await
    {
        // This verifier returns only closed, static guard messages, never SQL
        // messages, signed bytes, credentials or request payloads.
        eprintln!(
            "{}",
            serde_json::json!({"event":"expired_activation_settlement_rejected",
            "workId":work.work_id,"guard":error})
        );
        return Err(error);
    }
    let row = sqlx::query(r#"select o.activation_receipt,o.activation_receipt_digest
      from control.configuration_work w join control.runtime_activation_observation o
       on o.configuration_work_id=w.configuration_work_id and o.operation_id=w.operation_id
        and o.execution_attempt_id=w.execution_attempt_id and o.participant_id=w.participant_id
        and o.privacy_domain_id=w.privacy_domain_id and o.runtime_target_id=w.runtime_target_id
        and o.runtime_configuration_generation_id=w.runtime_configuration_generation_id
        and o.generation_digest=w.generation_digest and o.xds_version_digest=w.xds_version_digest
      join control.runtime_target t on t.runtime_target_id=w.runtime_target_id
       and t.participant_id=w.participant_id and t.privacy_domain_id=w.privacy_domain_id
      where w.configuration_work_id=$1::text::uuid and w.state='LEASED' and w.lease_owner=$2
       and w.execution_attempt_id=$3::text::uuid and w.execution_started_at is not null
       and w.participant_id=$4::text::uuid and w.privacy_domain_id=$5::text::uuid
       and o.capsule_digest=$6 and w.result_event_id is null and w.completed_at is null
       and t.state='STAGING' and t.desired_generation_digest=w.generation_digest
       and t.active_generation_digest is not distinct from w.predecessor_digest
       and w.lease_until>clock_timestamp()
       and (($7::text is null and $8 and not exists(select 1 from control.policy_activation_occurrence_target cohort
             where cohort.configuration_work_id=w.configuration_work_id)
         and exists(select 1 from control.runtime_configuration_generation g
             where g.runtime_configuration_generation_id=w.runtime_configuration_generation_id
              and g.cigl_profile_selection is not null and not (g.cigl_profile_selection ? 'policyRenewal')
              and g.state='ACTIVATING' and g.policy_generation_digest=w.policy_generation_digest))
        or exists(select 1 from control.policy_activation_occurrence oc join control.policy_generation pg on pg.policy_generation_id=oc.policy_generation_id where oc.activation_occurrence_id=$7::text::uuid and oc.total_target_count=1 and oc.matched_target_count=0 and pg.state='PREPARED' and not pg.active))
      for update of w,t"#)
      .bind(&work.work_id).bind(&config.worker_id).bind(&work.execution_attempt_id)
      .bind(&work.participant_id).bind(&work.privacy_domain_id).bind(format!("sha256:{}",actual.as_str()))
      .bind(&work.occurrence_id).bind(fenced).fetch_one(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "historical original compare-and-set rejected"))?;
    let value: Value = row
        .try_get("activation_receipt")
        .map_err(|_| "expired observation rejected")?;
    if value
        .get("activationReceiptCoseHex")
        .and_then(Value::as_str)
        != Some(hex_bytes(&retained.activation_receipt).as_str())
    {
        return Err("expired observation differs from native receipt".into());
    }
    let digest =
        Digest::of(canonical_bytes(&value).map_err(|_| "expired receipt encoding rejected")?);
    if row
        .try_get::<String, _>("activation_receipt_digest")
        .map_err(|_| "expired receipt digest unavailable")?
        != format!("sha256:{}", digest.as_str())
    {
        return Err("expired receipt digest rejected".into());
    }
    let event: String = sqlx::query_scalar("select uuidv7()::text")
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| owned_transaction_error_at(error, "expired event unavailable"))?;
    let revision:i64=sqlx::query_scalar("update control.runtime_target set state='FAILED',active_generation_digest=$1,desired_generation_digest=$1,xds_version_digest=$2,observed_at=to_timestamp($3::double precision/1000000000),revision=revision+1,updated_at=clock_timestamp() where runtime_target_id=$4::text::uuid returning revision::bigint")
      .bind(format!("sha256:{}",actual.as_str())).bind(format!("sha256:{}",token.xds_version_digest.as_str()))
      .bind(receipt.observed_at_ns.to_string()).bind(&work.target_id).fetch_one(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "expired target settlement rejected"))?;
    let changed = sqlx::query("update control.runtime_configuration_generation set state='ACTIVE',activated_at=to_timestamp($1::double precision/1000000000),revision=revision+1 where runtime_configuration_generation_id=$2::text::uuid and state='ACTIVATING'")
      .bind(receipt.observed_at_ns.to_string()).bind(&work.generation_id).execute(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "expired historical generation rejected"))?.rows_affected();
    if changed != 1 {
        return Err("expired historical generation rejected".into());
    }
    let changed = sqlx::query("update control.configuration_work set state='COMPLETED',lease_owner=null,lease_until=null,reconcile_after=null,result_receipt=$1,result_receipt_digest=$2,result_event_id=$3::text::uuid,last_error_code='PC-RUNTIME-3002',completed_at=clock_timestamp(),updated_at=clock_timestamp() where configuration_work_id=$4::text::uuid")
      .bind(&value).bind(format!("sha256:{}",digest.as_str())).bind(&event).bind(&work.work_id).execute(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "expired work settlement rejected"))?.rows_affected();
    if changed != 1 {
        return Err("expired work settlement rejected".into());
    }
    if work.occurrence_id.is_some() {
    let changed = sqlx::query("update control.policy_activation_occurrence_target set state='FAILED',observed_generation_digest=$1,activation_receipt_digest=$2,updated_at=clock_timestamp() where configuration_work_id=$3::text::uuid")
      .bind(format!("sha256:{}",actual.as_str())).bind(format!("sha256:{}",digest.as_str())).bind(&work.work_id).execute(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "expired cohort settlement rejected"))?.rows_affected();
    if changed != 1 {
        return Err("expired cohort settlement rejected".into());
    }
    let changed = sqlx::query("update control.policy_activation_occurrence set state='FAILED',matched_target_count=0,revision=revision+1,updated_at=clock_timestamp() where activation_occurrence_id=$1::text::uuid and total_target_count=1")
      .bind(&work.occurrence_id).execute(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "expired occurrence settlement rejected"))?.rows_affected();
    if changed != 1 {
        return Err("expired occurrence settlement rejected".into());
    }
    let changed = sqlx::query("update control.policy_activation set state='FAILED_FENCED',fenced_at=clock_timestamp(),row_version=row_version+1 where policy_activation_id=$1::text::uuid and state='PREPARED' and activated_at is null")
      .bind(&work.occurrence_id).execute(&mut *tx).await.map_err(|error| owned_transaction_error_at(error, "expired activation fence rejected"))?.rows_affected();
    if changed != 1 {
        return Err("expired activation fence rejected".into());
    }
    }
    let payload = canonical_bytes(&value).map_err(|_| "expired event encoding rejected")?;
    append_result_event(
        &mut tx,
        work,
        &event,
        "runtime-target.activated.v1",
        "runtime-targets",
        &payload,
        &digest,
    )
    .await?;
    update_operation_result(&mut tx, work, "FAILED", "STALE", revision).await?;
    Ok(digest)
    }.await;
    let digest = match result {
        Ok(digest) => digest,
        Err(error) => {
            tx.rollback()
                .await
                .map_err(|_| "expired settlement rollback failed")?;
            return Err(error);
        }
    };
    if tx.commit().await.is_err() {
        match settlement_readback(pool, config, work).await {
            Some((state, _, recorded))
                if state == "COMPLETED"
                    && recorded == Some(format!("sha256:{}", digest.as_str())) => {}
            _ => return Err(SETTLEMENT_PENDING.into()),
        }
    }
    eprintln!(
        "{}",
        serde_json::json!({"event":"unconfirmed_activation_settled","workId":work.work_id,"nativeEffectRetained":true,"servingRestored":false,"undelivered":pending.is_some(),"identitySuperseded":superseded,"expired":expired})
    );
    Ok(())
}
