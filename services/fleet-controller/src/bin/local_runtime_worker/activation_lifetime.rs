//! Startup budget is independent of signed source validity and human sessions.
use super::*;
use std::sync::OnceLock;
pub(super) const NEEDS_FRESH_SOURCES: &str = "activation inputs need fresh publication";
static MINIMUM: OnceLock<WorkerResult<u64>> = OnceLock::new();
pub(super) fn minimum_ms() -> WorkerResult<u64> {
    MINIMUM
        .get_or_init(|| {
            let raw = std::env::var("CONTROL_WORKER_ACTIVATION_MIN_REMAINING_MS").ok();
            let value = match raw {
                None => 15_000,
                Some(raw) if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => raw
                    .parse::<u64>()
                    .map_err(|_| "activation startup budget rejected")?,
                _ => return Err("activation startup budget rejected".into()),
            };
            if !(1_000..=3_600_000).contains(&value) {
                return Err("activation startup budget rejected".into());
            }
            Ok(value)
        })
        .clone()
}
pub(super) fn require(expiry: u64, now: u64) -> WorkerResult<()> {
    let minimum = minimum_ms()?.saturating_mul(1_000_000);
    if expiry.saturating_sub(now) < minimum {
        eprintln!(
            "{}",
            serde_json::json!({"event":"activation_sources_near_expiry","remainingMs":expiry.saturating_sub(now)/1_000_000,"minimumMs":minimum/1_000_000})
        );
        return Err(NEEDS_FRESH_SOURCES.into());
    }
    Ok(())
}

pub(super) const PREPARATION_OCCUPIED: &str = "another native preparation is still owned";

// A preflight claim lasts 30 seconds. Only retain the longer lease once the
// signed sources are ready. This CAS must never renew a later worker's claim.
pub(super) async fn retain_for_cutover(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
) -> WorkerResult<()> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "cutover lease unavailable")?;
    set_context(&mut tx, config).await?;
    let result = adjust_lease(&mut tx, config, work, 300).await;
    if !matches!(result, Ok(1)) {
        tx.rollback()
            .await
            .map_err(|_| "cutover lease rollback unavailable")?;
        return Err(match result {
            Err(error) => owned_transaction_error(error),
            _ => PREPARATION_OCCUPIED.into(),
        });
    }
    tx.commit()
        .await
        .map_err(|_| "cutover lease commit unavailable".into())
}

async fn adjust_lease(
    client: &mut sqlx::PgConnection,
    config: &Config,
    work: &ClaimedWork,
    seconds: i32,
) -> Result<u64, sqlx::Error> {
    // Queue briefly for lifecycle while holding no other source or row locks.
    // Later fences are fail-fast, including the module and policy triggers.
    sqlx::query("set local lock_timeout='500ms'")
        .execute(&mut *client)
        .await?;
    sqlx::query("select pg_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||openpc.current_participant_id()::text,0))")
        .execute(&mut *client).await?;
    sqlx::query("select openpc.lock_cigl_grant_sources(true)")
        .execute(&mut *client)
        .await?;
    // Once execution starts, release only for reconciliation of an exact
    // durable observation. An ambiguous native effect keeps the long lease.
    sqlx::query("update control.configuration_work w
        set lease_until=clock_timestamp()+make_interval(secs=>$3::integer),updated_at=clock_timestamp()
        where configuration_work_id=$1::text::uuid and state='LEASED' and lease_owner=$2
          and attempt_count=$4 and lease_until>clock_timestamp()
          and ((execution_started_at is null and execution_attempt_id is null)
            or ($3=2 and execution_started_at is not null and exists(
              select 1 from control.runtime_activation_observation o
              where o.configuration_work_id=w.configuration_work_id and o.operation_id=w.operation_id
                and o.execution_attempt_id=w.execution_attempt_id and o.runtime_target_id=w.runtime_target_id
                and o.runtime_configuration_generation_id=w.runtime_configuration_generation_id
                and o.generation_digest=w.generation_digest and o.xds_version_digest=w.xds_version_digest)))")
        .bind(&work.work_id).bind(&config.worker_id).bind(seconds).bind(work.attempt_count)
        .execute(client).await.map(|r| r.rows_affected())
}

/// Lease bookkeeping has no native effect. A confirmed abort may repeat it;
/// uncertainty leaves the original lease for normal claim/readback recovery.
pub(super) async fn defer(pool: &PgPool, config: &Config, work: &ClaimedWork) {
    for attempt in 1..=3 {
        let mut client = match pool.acquire().await {
            Ok(client) => client,
            Err(_) => {
                log_deferral(work, "connection", None, attempt, "UNAVAILABLE");
                return;
            }
        };
        let mut stage = "begin";
        let result: Result<u64, sqlx::Error> = async {
            sqlx::query("begin").execute(&mut *client).await?;
            stage = "context";
            sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),$3,true),openpc.assert_request_context(true)")
                .bind(&config.participant_id).bind(&config.privacy_domain_id)
                .bind("ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1")
                .execute(&mut *client).await?;
            stage = "fences";
            sqlx::query("set local statement_timeout='5s'").execute(&mut *client).await?;
            let changed = adjust_lease(&mut client, config, work, 2).await?;
            stage = "commit";
            sqlx::query("commit").execute(&mut *client).await?;
            Ok(changed)
        }.await;
        match result {
            Ok(changed) => {
                log_deferral(
                    work,
                    "commit",
                    None,
                    attempt,
                    if changed == 1 {
                        "DEFERRED"
                    } else {
                        "OWNERSHIP_CHANGED"
                    },
                );
                return;
            }
            Err(error) => {
                let sqlstate = error
                    .as_database_error()
                    .and_then(|db| db.code())
                    .map(|code| code.into_owned());
                let rollback = sqlx::query("rollback").execute(&mut *client).await.is_ok();
                let retry = rollback
                    && (matches!(sqlstate.as_deref(), Some("40001" | "40P01" | "55P03"))
                        || (stage == "fences"
                            && error.as_database_error().is_some_and(|db| {
                                db.code().as_deref() == Some("P0001")
                                    && db.message() == "PC-DATA-6007"
                            })));
                log_deferral(
                    work,
                    stage,
                    sqlstate.as_deref(),
                    attempt,
                    if retry {
                        "CONFIRMED_ABORT"
                    } else {
                        "READBACK_REQUIRED"
                    },
                );
                if !rollback || (stage == "commit" && sqlstate.is_none()) {
                    // Do not return a potentially unfinished transaction to the pool.
                    let _ = client.close().await;
                }
                if !retry || attempt == 3 {
                    readback(pool, config, work).await;
                    return;
                }
                tokio::time::sleep(Duration::from_millis(if attempt == 1 { 75 } else { 225 }))
                    .await;
            }
        }
    }
}
fn log_deferral(
    work: &ClaimedWork,
    stage: &str,
    sqlstate: Option<&str>,
    attempt: usize,
    outcome: &str,
) {
    eprintln!(
        "{}",
        serde_json::json!({"event":"activation_source_deferral",
        "workId":work.work_id,"stage":stage,"sqlstate":sqlstate,
        "databaseAttempt":attempt,"outcome":outcome,"reconcileOnly":work.reconcile_only})
    );
}

/// Read-only preparation precedes withdrawal and CIGL execution fences. Final
/// activation still reacquires sources and checks its exact signed capsule.
pub(super) async fn preflight(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
) -> WorkerResult<()> {
    let target = work.target_id.as_deref().ok_or("runtime target missing")?;
    let now = now_ms()?.saturating_mul(1_000_000);
    let identity = load_identity_publication(pool, config, target, now).await?;
    // The selected Fact publication is validated once during assembly.
    require(identity.expires_at_ns, now_ms()?.saturating_mul(1_000_000))
}

async fn readback(pool: &PgPool, config: &Config, work: &ClaimedWork) {
    let result: Result<Option<(String, bool, bool, bool)>, sqlx::Error> = async {
        let mut tx = pool.begin().await?;
        sqlx::query("set transaction read only").execute(&mut *tx).await?;
        sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),$3,true),openpc.assert_request_context(true)")
            .bind(&config.participant_id).bind(&config.privacy_domain_id)
            .bind("ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1")
            .execute(&mut *tx).await?;
        let row = sqlx::query_as("select state::text,coalesce(lease_owner=$2,false),coalesce(lease_until>clock_timestamp(),false),execution_started_at is not null from control.configuration_work where configuration_work_id=$1::text::uuid")
            .bind(&work.work_id).bind(&config.worker_id).fetch_optional(&mut *tx).await?;
        tx.rollback().await?;
        Ok(row)
    }.await;
    match result {
        Ok(Some((state, owned, live, started))) => eprintln!(
            "{}",
            serde_json::json!({
            "event":"activation_source_deferral_readback","workId":work.work_id,
            "state":state,"leaseOwned":owned,"leaseLive":live,"executionStarted":started})
        ),
        _ => log_deferral(work, "readback", None, 0, "UNAVAILABLE"),
    }
}
