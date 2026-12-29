//! Read the original durable boundary after an uncertain commit, never infer
//! absence from a timeout or mint another execution identity.
use super::*;

pub(super) const RECONCILE: &str = "activation intent requires original reconciliation";

pub(super) async fn read_committed(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
) -> WorkerResult<Option<String>> {
    let mut tx = pool.begin().await.map_err(|_| RECONCILE)?;
    set_context(&mut tx, config).await?;
    // Bound the wait for an in-flight marker transaction. Failure to establish
    // its outcome stays uncertain; it cannot become an unstarted retry.
    sqlx::query("set local statement_timeout='4s'")
        .execute(&mut *tx)
        .await
        .map_err(|_| RECONCILE)?;
    let row = sqlx::query(
        r#"select execution_attempt_id::text,
          execution_started_at is not null as started
        from control.configuration_work
        where configuration_work_id=$1::text::uuid and participant_id=$2::text::uuid
          and privacy_domain_id=$3::text::uuid and runtime_configuration_input_id=$4::text::uuid
          and configuration_digest=$5 and state='LEASED' and lease_owner=$6
          and lease_until>clock_timestamp()
        for share"#,
    )
    .bind(&work.work_id)
    .bind(&work.participant_id)
    .bind(&work.privacy_domain_id)
    .bind(&work.configuration_input_id)
    .bind(format!("sha256:{}", work.configuration_digest.as_str()))
    .bind(&config.worker_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| RECONCILE)?;
    let attempt: Option<String> = row.try_get("execution_attempt_id").map_err(|_| RECONCILE)?;
    let started: bool = row.try_get("started").map_err(|_| RECONCILE)?;
    if started != attempt.is_some() {
        return Err(RECONCILE.into());
    }
    tx.rollback().await.map_err(|_| RECONCILE)?;
    Ok(attempt)
}
