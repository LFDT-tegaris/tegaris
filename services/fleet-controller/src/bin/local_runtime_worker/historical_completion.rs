//! Settle original effects only. No activation, confirmation, new signature or
//! serving restoration occurs here; newer policy generations remain unchanged.
use super::*;
use openpc_fleet_controller::configuration_result::{
    WorkResultIdentity, append_result_event, update_operation_result,
};

#[derive(Default)]
pub(super) struct Recovery {
    next: Option<tokio::time::Instant>,
    reported: Option<String>,
}
impl Recovery {
    pub(super) async fn tick(&mut self, pool: &PgPool, config: &Config, plane: &RuntimePlane) {
        let now = tokio::time::Instant::now();
        if self.next.is_some_and(|next| now < next) {
            return;
        }
        self.next = Some(now + Duration::from_secs(2));
        let Some(store) = &plane.disposition else {
            return;
        };
        let result: WorkerResult<_> = async {
            // Both recovery paths require a runtime activation work row. Check
            // under the ordinary scoped runtime role before taking Participant
            // and source locks; an empty installation has no Participant yet.
            let mut scope = pool
                .begin()
                .await
                .map_err(|_| "historical settlement scope unavailable")?;
            set_context(&mut scope, config).await?;
            let has_work: bool = sqlx::query_scalar(
                "select exists(select 1 from control.configuration_work where participant_id=$1::text::uuid
                   and privacy_domain_id=$2::text::uuid and work_kind='RUNTIME_ACTIVATION'
                   and (state in ('PENDING','RECONCILING') or (state='LEASED' and lease_until<clock_timestamp())))
                 or exists(select 1 from control.policy_activation_occurrence where participant_id=$1::text::uuid
                   and privacy_domain_id=$2::text::uuid and state='PARTIAL' and total_target_count=1 and matched_target_count=1)",
            )
            .bind(&config.participant_id)
            .bind(&config.privacy_domain_id)
            .fetch_one(&mut *scope)
            .await
            .map_err(|_| "historical settlement work unavailable")?;
            scope
                .rollback()
                .await
                .map_err(|_| "historical settlement scope release failed")?;
            if !has_work {
                return Ok(None);
            }
            let mut tx = result_transaction(pool, config, "RUNTIME_ACTIVATION").await?;
            let event = match reconcile_in(
                &mut tx,
                config,
                store,
                &plane.agent_public_key,
                &plane.runtime_agent_public_key,
            ).await {
                Ok(event) => event,
                Err(error) => {
                    tx.rollback().await.map_err(|_| "historical settlement rollback failed")?;
                    return Err(error);
                }
            };
            tx.commit()
                .await
                .map_err(|_| "historical settlement commit failed")?;
            Ok(event)
        }
        .await;
        match result {
            Ok(event) => {
                self.reported = None;
                if let Some(event) = event {
                    eprintln!("{event}");
                }
            }
            Err(error) => {
                if self.reported.as_ref() != Some(&error) {
                    eprintln!(
                        "{}",
                        serde_json::json!({"event":"historical_activation_settlement_unavailable","boundary":error,"servingRestored":false})
                    );
                    self.reported = Some(error);
                }
            }
        }
    }
}
async fn reconcile_in(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    store: &openpc_fleet_controller::target_disposition::TargetDispositionStore,
    agent_public: &[u8],
    runtime_agent_public: &[u8],
) -> WorkerResult<Option<Value>> {
    sqlx::query("select openpc.assert_runtime_target_disposition_owner()")
        .execute(&mut **tx)
        .await
        .map_err(|_| "historical result owner rejected")?;
    let pending: Option<(String, String)> = sqlx::query_as(r#"select w.configuration_work_id::text,w.runtime_target_id::text
        from control.configuration_work w
        where w.participant_id=$1::text::uuid and w.privacy_domain_id=$2::text::uuid
          and w.work_kind='RUNTIME_ACTIVATION' and w.execution_started_at is not null
          and w.execution_attempt_id is not null and w.result_event_id is null and w.completed_at is null
          and (w.state='RECONCILING' or (w.state='LEASED' and w.lease_until<clock_timestamp()))
          and exists(select 1 from control.runtime_target_disposition_admission a
            join control.runtime_target_disposition_delivery d using(participant_id,privacy_domain_id,runtime_target_id,revision)
            join control.runtime_target_disposition_acknowledgement k using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest)
            where a.participant_id=w.participant_id and a.privacy_domain_id=w.privacy_domain_id
              and a.runtime_target_id=w.runtime_target_id and a.binding->>'action'='ConfirmActivation'
              and a.binding->'source'->>'original_work_id'=w.configuration_work_id::text
              and not exists(select 1 from control.runtime_target_disposition_admission later
                where later.participant_id=a.participant_id and later.privacy_domain_id=a.privacy_domain_id
                  and later.runtime_target_id=a.runtime_target_id and later.revision>a.revision)
              and (a.activation_proof->>'capsuleValidUntilNs')::numeric<=extract(epoch from clock_timestamp())*1000000000)
        order by w.created_at,w.configuration_work_id limit 1"#)
        .bind(&config.participant_id).bind(&config.privacy_domain_id)
        .fetch_optional(&mut **tx).await.map_err(|_| "historical activation selector unavailable")?;
    if let Some((work, target)) = pending {
        // Installed host keys authenticate historical evidence; no current
        // credential, Identity assertion or serving capability is produced.
        store.register_host_target_key(&target, agent_public)?;
        store.register_host_runtime_target_key(&target, runtime_agent_public)?;
        let original = store.acknowledged_expired_activation(tx, &work).await?;
        let identity = WorkResultIdentity {
            participant_id: &config.participant_id,
            privacy_domain_id: &config.privacy_domain_id,
            operation_id: &original.operation_id,
            work_id: &original.work_id,
            resource_id: &original.target_id,
        };
        let revision: i64 = sqlx::query_scalar(r#"update control.runtime_target set
            desired_generation_digest=$1,active_generation_digest=$1,xds_version_digest=$2,state='ACTIVE_MATCHED',
            observed_at=clock_timestamp(),revision=revision+1,updated_at=clock_timestamp()
            where participant_id=$3::text::uuid and privacy_domain_id=$4::text::uuid and runtime_target_id=$5::text::uuid
              and state='STAGING' and desired_generation_digest=$6 returning revision::bigint"#)
            .bind(format!("sha256:{}",original.capsule_digest.as_str())).bind(format!("sha256:{}",original.xds_version_digest.as_str()))
            .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&original.target_id)
            .bind(format!("sha256:{}",original.generation_digest.as_str()))
            .fetch_one(&mut **tx).await.map_err(|_| "historical target compare-and-set rejected")?;
        let count=sqlx::query("update control.runtime_configuration_generation set state='ACTIVE',activated_at=clock_timestamp(),revision=revision+1 where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and runtime_configuration_generation_id=$3::text::uuid and state='ACTIVATING' and generation_digest=$4")
            .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&original.generation_id)
            .bind(format!("sha256:{}",original.generation_digest.as_str())).execute(&mut **tx).await.map_err(|_| "historical generation update rejected")?.rows_affected();
        if count != 1 {
            return Err("historical generation compare-and-set rejected".into());
        }
        let event: String = sqlx::query_scalar("select uuidv7()::text")
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| "historical result identity unavailable")?;
        let count=sqlx::query("update control.configuration_work set state='COMPLETED',lease_owner=null,lease_until=null,reconcile_after=null,result_receipt=$1,result_receipt_digest=$2,result_event_id=$3::text::uuid,last_error_code=null,completed_at=clock_timestamp(),updated_at=clock_timestamp() where participant_id=$4::text::uuid and privacy_domain_id=$5::text::uuid and configuration_work_id=$6::text::uuid and (state='RECONCILING' or (state='LEASED' and lease_until<clock_timestamp())) and execution_started_at is not null and result_event_id is null and completed_at is null")
            .bind(&original.receipt).bind(format!("sha256:{}",original.receipt_digest.as_str())).bind(&event)
            .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&work).execute(&mut **tx).await.map_err(|_| "historical work result rejected")?.rows_affected();
        if count != 1 {
            return Err("historical work compare-and-set rejected".into());
        }
        // The target effect is historical truth. Do not promote an expired old
        // policy or retire a newer generation to finish the old occurrence.
        sqlx::query(r#"with mapped as(update control.policy_activation_occurrence_target set state='ACTIVE_MATCHED',
            observed_generation_digest=$1,activation_receipt_digest=$2,updated_at=clock_timestamp()
            where participant_id=$3::text::uuid and privacy_domain_id=$4::text::uuid and configuration_work_id=$5::text::uuid
              and state in('STAGING','WRITE_AMBIGUITY') returning activation_occurrence_id)
            , counts as(select ot.activation_occurrence_id,count(*) filter(where ot.state in('ACTIVE_MATCHED','ROLLED_BACK') or ot.configuration_work_id=$5::text::uuid)::bigint matched
              from control.policy_activation_occurrence_target ot where ot.participant_id=$3::text::uuid and ot.privacy_domain_id=$4::text::uuid
                and ot.activation_occurrence_id in(select activation_occurrence_id from mapped) group by ot.activation_occurrence_id)
            update control.policy_activation_occurrence o set state=case when counts.matched>0 then 'PARTIAL' else 'FAILED' end,
              matched_target_count=counts.matched,revision=revision+1,updated_at=clock_timestamp() from counts
            where o.participant_id=$3::text::uuid and o.privacy_domain_id=$4::text::uuid
              and o.activation_occurrence_id=counts.activation_occurrence_id"#)
            .bind(format!("sha256:{}",original.capsule_digest.as_str())).bind(format!("sha256:{}",original.receipt_digest.as_str()))
            .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&work).execute(&mut **tx).await.map_err(|_| "expired occurrence settlement rejected")?;
        let payload = canonical_bytes(&original.receipt)
            .map_err(|_| "historical receipt encoding rejected")?;
        append_result_event(
            tx,
            &identity,
            &event,
            "runtime-target.activated.v1",
            "runtime-targets",
            &payload,
            &original.receipt_digest,
        )
        .await?;
        update_operation_result(tx, &identity, "FAILED", "STALE", revision).await?;
        if let Some((occurrence, generation, _, _)) =
            expired_profiled_preparation(tx, config, Some(&work)).await?
        {
            close_profiled_preparation(tx, config, &occurrence, &generation).await?;
        }
        return Ok(Some(
            serde_json::json!({"event":"historical_activation_settled","workId":work,"targetId":target,"originalAckVerified":true,"servingRestored":false,"policyPromoted":false,"operationState":"FAILED","truthState":"STALE"}),
        ));
    }
    if let Some((occurrence, generation, work, target)) =
        expired_profiled_preparation(tx, config, None).await?
    {
        store.register_host_target_key(&target, agent_public)?;
        store.register_host_runtime_target_key(&target, runtime_agent_public)?;
        store.settled_expired_activation(tx, &work).await?;
        close_profiled_preparation(tx, config, &occurrence, &generation).await?;
        return Ok(Some(serde_json::json!({
            "event":"historical_profiled_preparation_closed","workId":work,"occurrenceId":occurrence
        })));
    }
    settle_unstarted(tx, config).await
}

// Only a reactivation of a previously promoted release may return to RETIRED.
async fn expired_profiled_preparation(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    work: Option<&str>,
) -> WorkerResult<Option<(String, String, String, String)>> {
    sqlx::query_as(r#"select o.activation_occurrence_id::text,g.policy_generation_id::text,
        w.configuration_work_id::text,t.runtime_target_id::text
      from control.policy_activation_occurrence o
      join control.policy_activation_occurrence_target c using(participant_id,privacy_domain_id,activation_occurrence_id)
      join control.policy_activation a on a.participant_id=o.participant_id and a.privacy_domain_id=o.privacy_domain_id
        and a.policy_activation_id=o.activation_occurrence_id and a.policy_generation_id=o.policy_generation_id
      join control.policy_generation g on g.participant_id=o.participant_id and g.privacy_domain_id=o.privacy_domain_id
        and g.policy_generation_id=o.policy_generation_id and g.generation_digest=o.target_generation_digest
      join control.configuration_work w on w.participant_id=c.participant_id and w.privacy_domain_id=c.privacy_domain_id
        and w.configuration_work_id=c.configuration_work_id and w.runtime_target_id=c.runtime_target_id
        and w.runtime_configuration_generation_id=c.runtime_configuration_generation_id and w.operation_id=c.command_operation_id
      join control.runtime_configuration_generation n on n.participant_id=w.participant_id and n.privacy_domain_id=w.privacy_domain_id
        and n.runtime_configuration_generation_id=w.runtime_configuration_generation_id and n.runtime_target_id=w.runtime_target_id
        and n.generation_digest=w.generation_digest and n.policy_generation_digest=w.policy_generation_digest
      join control.runtime_target t on t.participant_id=w.participant_id and t.privacy_domain_id=w.privacy_domain_id
        and t.runtime_target_id=w.runtime_target_id and t.policy_generation_digest=w.policy_generation_digest
      join lateral (select h.* from control.runtime_target_disposition_admission h
        where h.participant_id=t.participant_id and h.privacy_domain_id=t.privacy_domain_id and h.runtime_target_id=t.runtime_target_id
        order by h.revision desc limit 1) h on true
      join control.runtime_target_disposition_delivery d on d.participant_id=h.participant_id
        and d.privacy_domain_id=h.privacy_domain_id and d.runtime_target_id=h.runtime_target_id and d.revision=h.revision
      join control.runtime_target_disposition_acknowledgement k on k.participant_id=d.participant_id
        and k.privacy_domain_id=d.privacy_domain_id and k.runtime_target_id=d.runtime_target_id and k.delivery_digest=d.delivery_digest
      where o.participant_id=$1::text::uuid and o.privacy_domain_id=$2::text::uuid
        and ($3::text is null or w.configuration_work_id=$3::text::uuid)
        and o.state='PARTIAL' and o.total_target_count=1 and o.matched_target_count=1
        and c.phase='FORWARD' and c.state='ACTIVE_MATCHED' and c.activation_receipt_digest=w.result_receipt_digest
        and a.state='PREPARED' and a.activated_at is null and a.receipt_digest is null
        and g.state='PREPARED' and not g.active
        and w.state='COMPLETED' and w.work_kind='RUNTIME_ACTIVATION'
        and w.completed_at is not null and w.result_event_id is not null
        and w.policy_generation_digest='sha256:'||encode(g.generation_digest,'hex')
        and n.state='ACTIVE' and n.cigl_profile_selection->'policyRenewal'->>'activationOccurrenceRef'=
          'urn:openpc:resource:'||o.activation_occurrence_id::text
        and t.state='ACTIVE_MATCHED' and t.active_generation_digest=c.observed_generation_digest
        and t.desired_generation_digest=t.active_generation_digest and t.xds_version_digest=w.xds_version_digest
        and h.binding->>'action'='ConfirmActivation' and h.binding->'source'->>'original_work_id'=w.configuration_work_id::text
        and k.claims->>'installed_state'='ActivationConfirmed'
        and (h.activation_proof->>'capsuleValidUntilNs')::numeric<=extract(epoch from clock_timestamp())*1000000000
        and not exists(select 1 from control.configuration_work pending
          where pending.participant_id=t.participant_id and pending.privacy_domain_id=t.privacy_domain_id
            and pending.runtime_target_id=t.runtime_target_id and pending.work_kind='RUNTIME_ACTIVATION'
            and pending.state in ('PENDING','LEASED','RECONCILING'))
        and exists(select 1 from control.policy_generation prior
          where prior.participant_id=g.participant_id and prior.privacy_domain_id=g.privacy_domain_id
            and prior.scope_digest=g.scope_digest and prior.generation_digest=a.prior_generation_digest
            and prior.state='ACTIVE' and prior.active)
        and exists(select 1 from control.policy_activation_occurrence previous
          join control.policy_activation promoted on promoted.participant_id=previous.participant_id
            and promoted.privacy_domain_id=previous.privacy_domain_id and promoted.policy_activation_id=previous.activation_occurrence_id
            and promoted.policy_generation_id=previous.policy_generation_id
          where previous.participant_id=o.participant_id and previous.privacy_domain_id=o.privacy_domain_id
            and previous.release_bundle_id=o.release_bundle_id and previous.policy_generation_id=o.policy_generation_id
            and previous.state='ACTIVE_MATCHED' and promoted.state='ACTIVE'
            and promoted.activated_at is not null and promoted.receipt_digest is not null)
      order by o.activation_occurrence_id limit 1 for update of o,c,a,g,t nowait"#)
        .bind(&config.participant_id)
        .bind(&config.privacy_domain_id)
        .bind(work)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| owned_transaction_error_at(error, "historical profiled preparation unavailable"))
}

async fn close_profiled_preparation(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    occurrence: &str,
    generation: &str,
) -> WorkerResult<()> {
    for statement in [
        "update control.policy_activation_occurrence_target set state='FAILED',updated_at=clock_timestamp() where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and activation_occurrence_id=$3::text::uuid and phase='FORWARD' and state='ACTIVE_MATCHED'",
        "update control.policy_activation_occurrence set state='FAILED',matched_target_count=0,revision=revision+1,updated_at=clock_timestamp() where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and activation_occurrence_id=$3::text::uuid and state='PARTIAL'",
        "update control.policy_activation set state='FAILED_FENCED',fenced_at=clock_timestamp(),row_version=row_version+1 where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and policy_activation_id=$3::text::uuid and state='PREPARED'",
    ] {
        let count = sqlx::query(statement).bind(&config.participant_id).bind(&config.privacy_domain_id)
            .bind(occurrence).execute(&mut **tx).await
            .map_err(|error| owned_transaction_error_at(error, "historical preparation close failed"))?.rows_affected();
        if count != 1 {
            return Err("historical preparation compare-and-set rejected".into());
        }
    }
    let count = sqlx::query("update control.policy_generation set state='RETIRED' where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and policy_generation_id=$3::text::uuid and state='PREPARED' and not active")
        .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(generation).execute(&mut **tx).await
        .map_err(|error| owned_transaction_error_at(error, "historical generation retirement failed"))?.rows_affected();
    if count != 1 {
        return Err("historical generation compare-and-set rejected".into());
    }
    Ok(())
}

async fn settle_unstarted(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
) -> WorkerResult<Option<Value>> {
    // A missing current view can mean a compatible import is still pending.
    // Settle only a positively changed/deselected selection or retired bytes.
    // Claim still requires a current admitted input before any new native use.
    // Never infer no effect for started work.
    let row=sqlx::query(r#"select w.configuration_work_id::text work_id,w.operation_id::text operation_id,
        w.runtime_target_id::text target_id,w.runtime_configuration_generation_id::text generation_id,w.generation_digest
        from control.configuration_work w join control.runtime_configuration_input i
          on i.participant_id=w.participant_id and i.privacy_domain_id=w.privacy_domain_id
          and i.configuration_digest=decode(substring(w.configuration_digest from 8),'hex')
        join control.runtime_target t on t.participant_id=w.participant_id and t.privacy_domain_id=w.privacy_domain_id
          and t.runtime_target_id=w.runtime_target_id and t.state='STAGING' and t.desired_generation_digest=w.generation_digest
        where w.participant_id=$1::text::uuid and w.privacy_domain_id=$2::text::uuid and w.work_kind='RUNTIME_ACTIVATION'
          and w.resource_id=w.runtime_target_id and w.execution_started_at is null and w.execution_attempt_id is null
          and w.result_event_id is null and w.completed_at is null and not exists (
            select 1 from control.runtime_configuration_input_current_metadata current_input
            where current_input.participant_id=w.participant_id and current_input.privacy_domain_id=w.privacy_domain_id
             and current_input.configuration_digest=i.configuration_digest)
          and (exists(select 1 from control.runtime_configuration_input_current_metadata successor
                where successor.participant_id=w.participant_id and successor.privacy_domain_id=w.privacy_domain_id
                  and successor.configuration_digest<>i.configuration_digest)
            or not exists(select 1 from control.runtime_configuration_input selected_input
                where selected_input.participant_id=w.participant_id and selected_input.privacy_domain_id=w.privacy_domain_id
                  and selected_input.configuration_digest=i.configuration_digest and selected_input.selected)
            or not openpc.runtime_artifact_new_use_allowed(w.participant_id,w.privacy_domain_id,i.configuration_digest))
          and (w.state='PENDING' or (w.state='LEASED' and w.lease_until<clock_timestamp()))
          and not exists(select 1 from control.runtime_activation_observation o where o.participant_id=w.participant_id
            and o.privacy_domain_id=w.privacy_domain_id and o.configuration_work_id=w.configuration_work_id)
        order by w.created_at,w.configuration_work_id limit 1 for update of w,t for share of i skip locked"#)
        .bind(&config.participant_id).bind(&config.privacy_domain_id).fetch_optional(&mut **tx).await.map_err(|_| "unstarted original selector unavailable")?;
    let Some(row) = row else { return Ok(None) };
    let work: String = row.get("work_id");
    let operation: String = row.get("operation_id");
    let target: String = row.get("target_id");
    let generation: String = row.get("generation_id");
    let digest: String = row.get("generation_digest");
    let identity = WorkResultIdentity {
        participant_id: &config.participant_id,
        privacy_domain_id: &config.privacy_domain_id,
        operation_id: &operation,
        work_id: &work,
        resource_id: &target,
    };
    let count=sqlx::query("update control.runtime_configuration_generation set state='FAILED',revision=revision+1 where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and runtime_configuration_generation_id=$3::text::uuid and state='ACTIVATING' and generation_digest=$4")
        .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&generation).bind(&digest).execute(&mut **tx).await.map_err(|_| "unstarted generation settlement rejected")?.rows_affected();
    if count != 1 {
        return Err("unstarted generation compare-and-set rejected".into());
    }
    let revision:i64=sqlx::query_scalar("update control.runtime_target set state='FAILED',revision=revision+1,updated_at=clock_timestamp() where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and runtime_target_id=$3::text::uuid and state='STAGING' and desired_generation_digest=$4 returning revision::bigint")
        .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&target).bind(&digest).fetch_one(&mut **tx).await.map_err(|_| "unstarted target settlement rejected")?;
    let receipt = serde_json::json!({"errorCode":"PC-DATA-6007","resourceId":target,"terminal":true,"workKind":"RUNTIME_ACTIVATION","reason":"original_configuration_deselected_before_execution"});
    let payload = canonical_bytes(&receipt).map_err(|_| "unstarted receipt encoding rejected")?;
    let digest = Digest::of(&payload);
    let event: String = sqlx::query_scalar("select uuidv7()::text")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| "unstarted event identity unavailable")?;
    let count=sqlx::query("update control.configuration_work set state='FAILED',lease_owner=null,lease_until=null,result_receipt=$1,result_receipt_digest=$2,result_event_id=$3::text::uuid,last_error_code='PC-DATA-6007',completed_at=clock_timestamp(),updated_at=clock_timestamp() where configuration_work_id=$4::text::uuid and participant_id=$5::text::uuid and privacy_domain_id=$6::text::uuid and execution_started_at is null and execution_attempt_id is null and result_event_id is null and (state='PENDING' or (state='LEASED' and lease_until<clock_timestamp()))")
        .bind(&receipt).bind(format!("sha256:{}",digest.as_str())).bind(&event).bind(&work).bind(&config.participant_id).bind(&config.privacy_domain_id).execute(&mut **tx).await.map_err(|_| "unstarted work settlement rejected")?.rows_affected();
    if count != 1 {
        return Err("unstarted work compare-and-set rejected".into());
    }
    sqlx::query("with mapped as(update control.policy_activation_occurrence_target set state='FAILED',updated_at=clock_timestamp() where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and configuration_work_id=$3::text::uuid and state in('STAGING','WRITE_AMBIGUITY') returning activation_occurrence_id) update control.policy_activation_occurrence o set state='FAILED',revision=revision+1,updated_at=clock_timestamp() where o.participant_id=$1::text::uuid and o.privacy_domain_id=$2::text::uuid and o.activation_occurrence_id in(select activation_occurrence_id from mapped)")
        .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&work).execute(&mut **tx).await.map_err(|_| "unstarted occurrence settlement rejected")?;
    append_result_event(
        tx,
        &identity,
        &event,
        "runtime-target.activation-failed.v1",
        "runtime-targets",
        &payload,
        &digest,
    )
    .await?;
    update_operation_result(tx, &identity, "FAILED", "FAILED", revision).await?;
    Ok(Some(
        serde_json::json!({"event":"unstarted_activation_settled","workId":work,"targetId":target,"configurationSuperseded":true,"effectStarted":false}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "authentic retained activation originals only; all native result writes are rolled back"]
    async fn postgres_original_results_use_native_guards_and_rollback() {
        let config = Config::read().unwrap();
        let pool = config.connect().await.unwrap();
        let store=openpc_fleet_controller::target_disposition::TargetDispositionStore::from_host_installation(
            pool.clone(),config.participant_id.clone(),config.privacy_domain_id.clone(),config.fleet_key,
            read_key(&required("CONTROL_WORKER_TARGET_DISPOSITION_KEY_FILE").unwrap()).unwrap(),BTreeMap::new()).unwrap();
        let mut tx = result_transaction(&pool, &config, "RUNTIME_ACTIVATION")
            .await
            .unwrap();
        let policies:Value=sqlx::query_scalar("select coalesce(jsonb_agg(to_jsonb(p) order by policy_generation_id),'[]') from control.policy_generation p")
            .fetch_one(&mut *tx).await.unwrap();
        let dispositions:Value=sqlx::query_scalar("select coalesce(jsonb_agg(to_jsonb(d) order by runtime_target_id,revision),'[]') from control.runtime_target_disposition_delivery d")
            .fetch_one(&mut *tx).await.unwrap();
        let before:Value=sqlx::query_scalar("select coalesce(jsonb_agg(to_jsonb(w) order by configuration_work_id),'[]') from control.configuration_work w")
            .fetch_one(&mut *tx).await.unwrap();
        let receipt_public =
            PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.agent_key)
                .unwrap()
                .verifier()
                .sec1_bytes();
        let runtime_public = RuntimeWireSigner::from_secret_bytes(config.agent_key)
            .unwrap()
            .verifier()
            .public_key_bytes();
        let first = reconcile_in(&mut tx, &config, &store, &receipt_public, &runtime_public)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first["event"], "historical_activation_settled");
        assert_eq!(first["servingRestored"], false);
        assert_eq!(first["policyPromoted"], false);
        assert_eq!(first["workId"], "01a126e3-0f46-7d79-a501-8027250a618d");
        let second = reconcile_in(&mut tx, &config, &store, &receipt_public, &runtime_public)
            .await
            .unwrap()
            .unwrap();
        let third = reconcile_in(&mut tx, &config, &store, &receipt_public, &runtime_public)
            .await
            .unwrap()
            .unwrap();
        for event in [&second, &third] {
            assert_eq!(event["event"], "unstarted_activation_settled");
            assert_eq!(event["effectStarted"], false);
        }
        assert_ne!(second["workId"], third["workId"]);
        assert!(
            reconcile_in(&mut tx, &config, &store, &receipt_public, &runtime_public)
                .await
                .unwrap()
                .is_none()
        );
        let after_policies:Value=sqlx::query_scalar("select coalesce(jsonb_agg(to_jsonb(p) order by policy_generation_id),'[]') from control.policy_generation p")
            .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(policies, after_policies);
        let after_dispositions:Value=sqlx::query_scalar("select coalesce(jsonb_agg(to_jsonb(d) order by runtime_target_id,revision),'[]') from control.runtime_target_disposition_delivery d")
            .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(dispositions, after_dispositions);
        let remaining:i64=sqlx::query_scalar("select count(*) from control.configuration_work where work_kind='RUNTIME_ACTIVATION' and state in('PENDING','LEASED','RECONCILING')")
            .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(remaining, 0);
        tx.rollback().await.unwrap();
        let mut verify = pool.begin().await.unwrap();
        set_context(&mut verify, &config).await.unwrap();
        let originals:Value=sqlx::query_scalar("select coalesce(jsonb_agg(to_jsonb(w) order by configuration_work_id),'[]') from control.configuration_work w")
            .fetch_one(&mut *verify).await.unwrap();
        assert_eq!(before, originals);
        verify.rollback().await.unwrap();
        pool.close().await;
    }
}
