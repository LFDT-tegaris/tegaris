//! Holds the current source fences through the existing signed target effect.
use super::*;
use openpc_fleet_controller::cigl_publication::profile_activation::VerifiedProfileActivation;
use sqlx::{Postgres, Transaction};

/// Classify authenticated original custody, never current serving authority.
/// The caller verifies signatures and retained bytes before using this result.
pub(super) fn recovered_activation_expired(
    work: &ClaimedWork,
    capsule: &RuntimeCapsule,
    token: &openpc_runtime_agent::RuntimeActivationToken,
    receipt: &openpc_runtime_agent::TargetActivationReceipt,
    capsule_digest: &Digest,
    now_ns: u64,
) -> WorkerResult<bool> {
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    if work.generation_id.as_deref() != Some(&capsule.capsule_id)
        || capsule.target_runtime_id != target
        || capsule
            .digest()
            .map_err(|_| "CIGL recovered capsule rejected")?
            != *capsule_digest
        || capsule.previous_capsule_digest != work.predecessor_digest
        || capsule.policy_bundle_digest != work.policy()?.generation_digest
        || capsule.not_before_ns > now_ns
        || token.target_runtime_id != target
        || token.occurrence_id != work.occurrence_id.as_deref().unwrap_or(&work.work_id)
        || token.desired_generation_digest != *capsule_digest
        || Some(&token.xds_version_digest) != work.xds_version_digest.as_ref()
        || token.expected_previous_generation_digest != work.predecessor_digest
        || receipt.target_runtime_id != target
        || receipt.capsule_digest != *capsule_digest
        || receipt.contract_set_manifest_digest != capsule.contract_set_manifest_digest
        || receipt.complete_component_set_digest != capsule.complete_component_set_digest
        || receipt.status != 1
        || receipt.reason_code != "ACTIVE_LOCAL"
        || receipt.signer_id != "openpc-local-agent-signer"
        || receipt.observed_at_ns < capsule.not_before_ns
        || receipt.observed_at_ns >= capsule.hard_expiry_ns
        || receipt.observed_at_ns < token.issued_at_ns
        || receipt.observed_at_ns >= token.expires_at_ns
        || receipt.observed_at_ns > now_ns
    {
        return Err("CIGL reconciliation generation rejected".into());
    }
    Ok(now_ns >= capsule.hard_expiry_ns)
}

pub(super) async fn restore_unstarted(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
) -> WorkerResult<()> {
    if work.work_kind != "RUNTIME_ACTIVATION" {
        return Ok(());
    }
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    if !directory.join("bootstrap.json").exists() {
        return Ok(());
    }
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "CIGL handoff recovery unavailable")?;
    let result: WorkerResult<()> = async {
    sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),'ACT-CIGL_ANALYSES_READ_RESOURCE-V1',false)")
        .bind(&work.participant_id).bind(&work.privacy_domain_id).execute(&mut *tx).await
        .map_err(|_| "CIGL handoff recovery scope rejected")?;
    sqlx::query("set local lock_timeout='5s'").execute(&mut *tx).await
        .map_err(owned_transaction_error)?;
    sqlx::query("select openpc.lock_cigl_invalidation_participant()")
        .execute(&mut *tx).await.map_err(owned_transaction_error)?;
    let isolation: String = sqlx::query_scalar("select current_setting('transaction_isolation') from openpc.lock_cigl_grant_sources(true)")
        .fetch_one(&mut *tx).await.map_err(owned_transaction_error)?;
    if isolation != "read committed" {
        return Err("CIGL recovery source isolation rejected".into());
    }
    let unstarted: Option<bool> = sqlx::query_scalar("select execution_started_at is null from control.configuration_work where configuration_work_id=$1::text::uuid and state='LEASED' and lease_owner=$2 for update")
        .bind(&work.work_id).bind(&config.worker_id).fetch_optional(&mut *tx).await
        .map_err(|_| "CIGL handoff recovery work rejected")?;
    if unstarted != Some(true) {
        return Ok(());
    }
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
        .map_err(|_| "CIGL handoff recovery trust rejected")?
        .verifier()
        .sec1_bytes();
    let manifest = read_target_bootstrap(&directory, &public)?;
    if let Some(predecessor) = work.predecessor_digest.as_ref()
        && manifest.capsule_digest != *predecessor
    {
        // This recovery suffix is confined to an approved CIGL-profile
        // successor. Ordinary source/recovery workflows retain their owner.
        let profiled: bool = sqlx::query_scalar("select generation.cigl_profile_selection is not null from control.configuration_work current_work join control.runtime_configuration_generation generation on generation.runtime_configuration_generation_id=current_work.runtime_configuration_generation_id and generation.participant_id=current_work.participant_id and generation.privacy_domain_id=current_work.privacy_domain_id where current_work.configuration_work_id=$1::text::uuid and current_work.state='LEASED' and current_work.lease_owner=$2 and current_work.lease_until>clock_timestamp() and current_work.execution_started_at is null")
            .bind(&work.work_id).bind(&config.worker_id).fetch_one(&mut *tx).await
            .map_err(|_| "CIGL historical successor identity rejected")?;
        if !profiled {
            return Ok(());
        }
        // The original effect can commit before bootstrap publication and
        // later settle historically. Recover only its expired descriptor;
        // never issue current confirmation, reuse an ACK or grant serving.
        let retained = retained_target::read_installed(config, target)
            .map_err(|_| "CIGL historical journal unavailable")?;
        let now_ns = now_ms()?.saturating_mul(1_000_000);
        if retained
            .capsule
            .digest()
            .map_err(|_| "CIGL historical capsule rejected")?
            != *predecessor
            || retained.capsule.hard_expiry_ns > now_ns
            || retained.manifest.source_only
            || manifest.participant_id != work.participant_id
            || manifest.privacy_domain_id != work.privacy_domain_id
            || manifest.target_runtime_id != target
            || manifest.authority_signer_id != config.worker_id
        {
            return Err("CIGL historical bootstrap identity rejected".into());
        }
        let completed = sqlx::query_scalar::<_, String>(r#"select original.configuration_work_id::text
          from control.configuration_work original
          join control.runtime_activation_observation observed
           on observed.participant_id=original.participant_id and observed.privacy_domain_id=original.privacy_domain_id
            and observed.configuration_work_id=original.configuration_work_id and observed.operation_id=original.operation_id
            and observed.execution_attempt_id=original.execution_attempt_id
            and observed.runtime_target_id=original.runtime_target_id
            and observed.runtime_configuration_generation_id=original.runtime_configuration_generation_id
            and observed.generation_digest=original.generation_digest
            and observed.activation_receipt_digest=original.result_receipt_digest
          join control.runtime_target target on target.participant_id=original.participant_id
           and target.privacy_domain_id=original.privacy_domain_id and target.runtime_target_id=original.runtime_target_id
          where original.participant_id=$1::text::uuid and original.privacy_domain_id=$2::text::uuid
           and original.runtime_target_id=$3::text::uuid and original.state='COMPLETED'
           and target.active_generation_digest=$4
           and observed.capsule_digest=$4 and original.runtime_configuration_generation_id=$5::text::uuid
           and observed.activation_receipt->>'activationReceiptCoseHex'=$6
          for share of original,target"#)
            .bind(&work.participant_id).bind(&work.privacy_domain_id).bind(target)
            .bind(format!("sha256:{}", predecessor.as_str())).bind(&retained.capsule.capsule_id)
            .bind(hex_bytes(&retained.activation_receipt)).fetch_all(&mut *tx).await
            .map_err(|_| "CIGL historical original settlement unavailable")?;
        if completed.len() != 1
            || !historical_bootstrap_matches(
                &manifest.capsule_digest,
                manifest.suspended_for_work.as_deref(),
                retained.capsule.previous_capsule_digest.as_ref(),
                &completed[0],
                retained.capsule.hard_expiry_ns,
                now_ns,
            )
        {
            return Err("CIGL historical original settlement rejected".into());
        }
        // The authentic journal reader supplies signed artifact/identity
        // closure. An expired capsule and absent disposition keep the target
        // fenced; its successor still needs genuine activation/ACK/currentness.
        write_target_bootstrap(&directory, retained.manifest, config.fleet_key)?;
        eprintln!(
            "{}",
            serde_json::json!({"event":"cigl_expired_predecessor_bootstrap_reconciled","target_id":target,"original_work_id":completed[0],"successor_work_id":work.work_id,"serving_authority":"NONE_EXPIRED","activation_replayed":false})
        );
        return Ok(());
    }
    if manifest.suspended_for_work.as_deref() != Some(&work.work_id) {
        return Ok(());
    }
    if manifest.participant_id != work.participant_id
        || manifest.privacy_domain_id != work.privacy_domain_id
        || manifest.target_runtime_id != target
        || manifest.authority_signer_id != config.worker_id
        || Some(&manifest.capsule_digest) != work.predecessor_digest.as_ref()
    {
        return Err("CIGL handoff recovery predecessor rejected".into());
    }
    // No execution began, but that is not authority to restore a predecessor.
    // Keep the signed suspension until disposition delivery/antirollback exists.
    eprintln!(
        r#"{{"level":"warn","event":"retained_target_restore_blocked","boundary":"bootstrap_disposition_unavailable"}}"#
    );
    Ok(())
    }.await;
    tx.rollback()
        .await
        .map_err(|_| "CIGL handoff recovery release failed")?;
    result
}

pub(super) async fn wait_for_observation(
    config: &Config,
    target: &str,
    capsule: &Digest,
    generation: u64,
    sequence: u64,
    activated_at_ns: u64,
    expires_at_ns: u64,
) -> WorkerResult<u64> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    let public = RuntimeWireSigner::from_secret_bytes(config.agent_key)
        .map_err(|_| "canonical agent signer unavailable")?
        .verifier()
        .public_key_bytes();
    loop {
        let now_ns = now_ms()?.saturating_mul(1_000_000);
        if now_ns >= expires_at_ns {
            return Err("target observed capsule expired".into());
        }
        if let Some(observation) = openpc_fleet_controller::runtime_target_observation::read(
            &Path::new("/runtime/target-bootstrap").join(target),
            &public,
            target,
            "openpc-local-agent-signer",
            capsule,
            generation,
            now_ns,
        )
        .map_err(|_| "target request observation rejected")?
        {
            if observation.agent_sequence != sequence
                || observation.acknowledged_at_ns < activated_at_ns
            {
                return Err("target request observation identity rejected".into());
            }
            return Ok(observation.acknowledged_at_ns / 1_000_000);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("target request observation pending".into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Revalidate current restoration permission under its genuine SQL owners.
/// This transaction may guard local publication or a completed observation;
/// it must never span an ACK or serving-request wait that needs these owners.
async fn reconciliation_source_fence(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    plane: &RuntimePlane,
    capsule_digest: &Digest,
    require_serving: bool,
) -> WorkerResult<Option<Transaction<'static, Postgres>>> {
    use openpc_fleet_controller::cigl_publication::profile_invalidation::{
        generation_is_invalidated, lock_sources,
    };
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    let generation_id = work
        .generation_id
        .as_deref()
        .ok_or("CIGL generation unavailable")?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "CIGL reconciliation fence unavailable")?;
    sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),'ACT-CIGL_ANALYSES_READ_RESOURCE-V1',false)")
        .bind(&work.participant_id).bind(&work.privacy_domain_id).execute(&mut *tx).await
        .map_err(|_| "CIGL reconciliation scope rejected")?;
    // This branch may restore transport, so it needs fresh admission. A denied,
    // busy or unavailable gate suppresses serving, never the verified original
    // result above. No token is sent again and no new effect identity is made.
    if require_work_configuration(work, config).is_err()
        || !matches!(
            runtime_artifact_new_use_allowed(
                &mut tx,
                &work.participant_id,
                &work.privacy_domain_id,
                &work.configuration_digest,
            )
            .await,
            Ok(true)
        )
    {
        eprintln!(
            r#"{{"level":"warn","event":"retained_target_restore_blocked","boundary":"runtime_artifact_admission"}}"#
        );
        return Ok(None);
    }
    lock_sources(&mut tx)
        .await
        .map_err(|_| "CIGL reconciliation source fence unavailable")?;
    // Source/lifecycle fences precede work/target rows. Keep this genuine
    // lease owner and attempt stable only across local guarded transitions;
    // the transaction is released before every external observation wait.
    let owned: Option<i32> = sqlx::query_scalar("select 1 from control.configuration_work where configuration_work_id=$1::text::uuid and state='LEASED' and lease_owner=$2 and lease_until>clock_timestamp() and execution_attempt_id=$3::text::uuid for share")
        .bind(&work.work_id).bind(&config.worker_id).bind(&work.execution_attempt_id)
        .fetch_optional(&mut *tx).await.map_err(|error| {
            log_lease_failure(work, "source_fence", "sql", Some(&error));
            "CIGL reconciliation source lease unavailable"
        })?;
    if owned != Some(1) {
        log_lease_predicates(&mut tx, config, work, "source_fence").await;
        return Err("CIGL reconciliation source lease compare-and-set rejected".into());
    }
    plane
        .source_custody
        .record_consumer_use(
            &mut tx,
            openpc_fleet_controller::runtime_artifact_source::SourceConsumerUse {
                configuration_digest: work.configuration_digest.clone(),
                consumer_id: "cigl-reconciliation".into(),
                boundary: Some(openpc_fleet_controller::runtime_artifact_source::SourceConsumerBoundary::CiglReconciliation),
                target_id: work.target_id.clone(),
                original_id: work.work_id.clone(),
            },
        )
        .await
        .map_err(|_| "CIGL reconciliation source custody unavailable")?;
    // Always authenticate the existing exact scope/suspension/predecessor.
    let serving = retained_target::serving_bootstrap_available(config, work, capsule_digest)?;
    if generation_is_invalidated(&mut tx, target, generation_id, capsule_digest)
        .await
        .map_err(|_| "CIGL reconciliation effect rejected")?
        || (require_serving && !serving)
    {
        return Ok(None);
    }
    Ok(Some(tx))
}

// Closed diagnostics expose only ownership predicates and SQLSTATE. Never
// print database messages, SQL text, credentials or signed custody bytes.
fn log_lease_failure(work: &ClaimedWork, stage: &str, cause: &str, error: Option<&sqlx::Error>) {
    let sqlstate = error
        .and_then(|e| e.as_database_error())
        .and_then(|e| e.code());
    eprintln!(
        "{}",
        serde_json::json!({
            "level":"warn", "event":"cigl_reconciliation_lease_rejected",
            "stage":stage, "cause":cause, "sqlstate":sqlstate.as_deref(),
            "work_id":work.work_id, "operation_id":work.operation_id,
            "execution_attempt_id":work.execution_attempt_id, "target_id":work.target_id
        })
    );
}
async fn log_lease_predicates(
    tx: &mut Transaction<'static, Postgres>,
    config: &Config,
    work: &ClaimedWork,
    stage: &str,
) {
    let result = sqlx::query_scalar::<_, serde_json::Value>(
        "select jsonb_build_object('state_matches',state='LEASED','owner_matches',lease_owner=$2,'lease_live',lease_until>clock_timestamp(),'attempt_matches',execution_attempt_id=$3::text::uuid,'participant_matches',participant_id=$4::text::uuid,'privacy_matches',privacy_domain_id=$5::text::uuid,'database_time',clock_timestamp(),'lease_until',lease_until) from control.configuration_work where configuration_work_id=$1::text::uuid"
    ).bind(&work.work_id).bind(&config.worker_id).bind(&work.execution_attempt_id)
        .bind(&work.participant_id).bind(&work.privacy_domain_id).fetch_optional(&mut **tx).await;
    match result {
        Ok(predicates) => eprintln!(
            "{}",
            serde_json::json!({
                "level":"warn", "event":"cigl_reconciliation_lease_rejected",
                "stage":stage, "cause":"compare_and_set", "work_id":work.work_id,
                "operation_id":work.operation_id, "execution_attempt_id":work.execution_attempt_id,
                "target_id":work.target_id, "visible":predicates.is_some(), "predicates":predicates
            })
        ),
        Err(error) => log_lease_failure(work, stage, "predicate_read_sql", Some(&error)),
    }
}

// Only a definite serialization abort can retry. Unknown failures and a
// zero-row ownership/expiry comparison remain terminal. Cancellation drops the
// in-flight SQL transaction; all attempts share one absolute phase clock.
#[derive(Debug, PartialEq)]
enum LeaseRenewalFailure<E> {
    Sql(E),
    Deadline,
}
async fn bounded_lease_renewal<F, Fut, E>(
    mut attempt: F,
    retryable: impl Fn(&E) -> bool,
    budget: std::time::Duration,
) -> std::result::Result<u64, LeaseRenewalFailure<E>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<u64, E>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        match tokio::time::timeout_at(deadline, attempt()).await {
            Ok(Ok(rows)) => return Ok(rows),
            Ok(Err(error)) if retryable(&error) => {}
            Ok(Err(error)) => return Err(LeaseRenewalFailure::Sql(error)),
            Err(_) => return Err(LeaseRenewalFailure::Deadline),
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(LeaseRenewalFailure::Deadline);
        }
        tokio::time::sleep(std::time::Duration::from_millis(25).min(deadline - now)).await;
    }
}

pub(super) async fn reconcile_observed(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    plane: &RuntimePlane,
    capsule_digest: &Digest,
    signed_receipt: &[u8],
) -> WorkerResult<()> {
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    let renewed = bounded_lease_renewal(
        || async {
            // A serialization abort has no effect. Start a new authoritative
            // transaction for this same work/owner/attempt; never replay custody.
            let mut lease = pool.begin().await?;
            sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),$3,true),openpc.assert_request_context(true)")
                .bind(&config.participant_id).bind(&config.privacy_domain_id)
                .bind("ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1")
                .execute(&mut *lease).await?;
            let renewed = sqlx::query("update control.configuration_work set lease_until=clock_timestamp()+interval '90 seconds',updated_at=clock_timestamp() where configuration_work_id=$1::text::uuid and state='LEASED' and lease_owner=$2 and lease_until>clock_timestamp() and execution_attempt_id=$3::text::uuid")
                .bind(&work.work_id).bind(&config.worker_id).bind(&work.execution_attempt_id)
                .execute(&mut *lease).await?.rows_affected();
            if renewed != 1 {
                log_lease_predicates(&mut lease, config, work, "renewal").await;
            }
            lease.commit().await?;
            Ok::<_, sqlx::Error>(renewed)
        },
        |error| error.as_database_error().and_then(|db| db.code()).as_deref() == Some("40001"),
        std::time::Duration::from_secs(4),
    ).await.map_err(|failure| {
        match failure {
            LeaseRenewalFailure::Sql(error) => log_lease_failure(work, "renewal", "sql", Some(&error)),
            LeaseRenewalFailure::Deadline => log_lease_failure(work, "renewal", "absolute_retry_deadline", None),
        }
        "CIGL reconciliation lease renewal rejected".to_owned()
    })?;
    if renewed != 1 {
        return Err("CIGL reconciliation lease compare-and-set rejected".into());
    }
    // The effect may commit before bootstrap publication. Read the exact
    // authentic target journal and signed source closure, rather than require
    // a bootstrap for the not-yet-reconciled effect. The existing reader binds
    // scope, original generation/work/occurrence and predecessor, fails closed
    // for a different committed effect, and never creates serving permission.
    let sources = retained_target::read(config, work)
        .map_err(|_| "CIGL reconciliation canonical custody rejected")?
        .ok_or("CIGL reconciliation original effect unavailable")?;
    let mut original_manifest = sources.manifest;
    let capsule = sources.capsule;
    let activation_token = sources.activation_token;
    let activation_receipt = sources.activation_receipt;
    let now_ns = now_ms()?.saturating_mul(1_000_000);
    let token = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "CIGL reconciliation control trust rejected")?
        .verifier()
        .verify_activation_token(&activation_token)
        .map_err(|_| "CIGL reconciliation token rejected")?;
    let receipt = RuntimeWireSigner::from_secret_bytes(config.agent_key)
        .map_err(|_| "CIGL reconciliation trust rejected")?
        .verifier()
        .verify_receipt(signed_receipt)
        .map_err(|_| "CIGL reconciliation receipt rejected")?;
    if activation_receipt != signed_receipt {
        return Err("CIGL reconciliation generation rejected".into());
    }
    // A signed receipt and retained journal prove the effect at its historical
    // observation time. After expiry the target is already fail-closed, but
    // recovery must still settle durable control state so a successor can use
    // the observed capsule as its predecessor.
    if recovered_activation_expired(work, &capsule, &token, &receipt, capsule_digest, now_ns)? {
        eprintln!(
            "{}",
            serde_json::json!({"level":"info",
            "event":"cigl_historical_activation_reconciled", "work_id":work.work_id,
            "operation_id":work.operation_id, "execution_attempt_id":work.execution_attempt_id,
            "target_id":target, "serving_authority":"NONE_EXPIRED"})
        );
        return Ok(());
    }
    // Finish only the authentic original effect's interrupted bootstrap suffix.
    // No new activation/effect is created and expired custody returned above
    // cannot acquire serving permission. The original native source owner must
    // independently validate the target, credential and live same-work lease.
    if !retained_target::serving_bootstrap_available(config, work, capsule_digest)? {
        let Some(fence) =
            reconciliation_source_fence(pool, config, work, plane, capsule_digest, false).await?
        else {
            return Ok(());
        };
        // Release row/source locks before separate owner I/O and genuine ACK.
        fence
            .rollback()
            .await
            .map_err(|_| "CIGL original bootstrap fence release failed")?;
        let peer = plane.target_identity(target)?;
        let store = plane
            .disposition
            .as_ref()
            .ok_or("CIGL original disposition owner unavailable")?;
        original_manifest.target_disposition = Some(
            store
                .bootstrap_for_activation(&peer, &capsule)
                .await
                .map_err(|_| "CIGL original bootstrap source rejected")?,
        );
        original_manifest.suspended_for_work = None;
        let Some(publication_fence) =
            reconciliation_source_fence(pool, config, work, plane, capsule_digest, false).await?
        else {
            return Ok(());
        };
        let directory = Path::new("/runtime/target-bootstrap").join(target);
        if directory.join("bootstrap.json").exists() {
            let public =
                PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
                    .map_err(|_| "CIGL bootstrap restriction trust rejected")?
                    .verifier()
                    .sec1_bytes();
            let previous = read_target_bootstrap(&directory, &public)?;
            openpc_fleet_controller::runtime_target::preserve_reconstructed_target_restrictions(
                &mut original_manifest,
                &previous,
            )
            .map_err(|_| "CIGL pending bootstrap restrictions rejected")?;
        }
        write_target_bootstrap(&directory, original_manifest, config.fleet_key)?;
        publication_fence
            .rollback()
            .await
            .map_err(|_| "CIGL bootstrap publication fence release failed")?;
        eprintln!(
            "{}",
            serde_json::json!({"event":"cigl_original_bootstrap_reconciled","work_id":work.work_id,"operation_id":work.operation_id,"execution_attempt_id":work.execution_attempt_id,"target_id":target,"new_effect":false,"serving_confirmation":"REQUIRED"})
        );
    }
    // Expired custody settles only the original effect above. Still-live
    // recovery must obtain current confirmation before restoring transport.
    disposition_restore::confirm_observed(
        config,
        plane,
        target,
        capsule_digest,
        disposition_restore::ConfirmationMode::ReconcileOriginal,
    )
    .await?;
    let Some(tx) =
        reconciliation_source_fence(pool, config, work, plane, capsule_digest, true).await?
    else {
        return Ok(());
    };
    let identity = plane.target_identity(target)?;
    let xds = work
        .xds_version_digest
        .as_ref()
        .ok_or("CIGL xDS generation unavailable")?;
    let mut state = plane
        .fleet
        .state(target)
        .map_err(|_| "CIGL Fleet state unavailable")?;
    if matches!(
        state,
        TargetState::Discovered | TargetState::ActiveMismatch | TargetState::Failed
    ) {
        plane
            .fleet
            .command_generation(pc_runtime_types::DesiredGeneration {
                occurrence_id: work
                    .occurrence_id
                    .clone()
                    .unwrap_or_else(|| work.work_id.clone()),
                target_id: target.into(),
                capsule_digest: capsule_digest.clone(),
                xds_snapshot_digest: xds.clone(),
                expected_previous_generation_digest: work.predecessor_digest.clone(),
                expires_at_ms: capsule.hard_expiry_ns / 1_000_000,
            })
            .map_err(|_| "CIGL reconciliation desired generation rejected")?;
        state = TargetState::Staging;
    }
    if state == TargetState::Staging {
        plane
            .fleet
            .accept_prepared(target, capsule_digest)
            .map_err(|_| "CIGL reconciliation custody observation rejected")?;
        state = TargetState::Prepared;
    }
    if state == TargetState::Prepared {
        let provider = work
            .provider_receipt
            .as_ref()
            .ok_or("qualified provider receipt unavailable")?;
        qualify_provider_profile(
            &receipt_bytes(provider, "artifactCbor")?,
            provider
                .get("artifactDigest")
                .and_then(Value::as_str)
                .ok_or("qualified provider digest unavailable")?,
        )
        .map_err(|_| "qualified provider replay rejected")?;
        let resources = openpc_fleet_controller::envoy_resources::protected_resources(
            ProtectedListenerConfig {
                event_socket_lifetime_ms: activation_inputs::event_socket_lifetime(work)?,
                target_id: target,
                capsule_id: &capsule.capsule_id,
                capsule_generation: capsule.generation,
                request_timeout_ms: activation_inputs::request_timeout(work)?,
                bind_address: &plane.config.protected_bind,
                port: plane.config.protected_port,
                pds_socket: &plane.config.pds_socket,
                broker_socket: &plane.config.broker_socket,
                certificate_file: &plane.config.protected_certificate,
                private_key_file: &plane.config.protected_key,
                workload_ca_file: &plane.config.workload_ca,
            },
        )
        .map_err(|_| "CIGL reconciliation protected resources rejected")?;
        plane
            .ads
            .publish_version(target, resources, xds.clone())
            .map_err(|_| "CIGL reconciliation ADS publication rejected")?;
        state = TargetState::XdsPending;
    }
    // Publication was admitted and its source use recorded. Release the
    // source/grant owners before the target needs them for ACK/current serving.
    // A failed wait leaves the same retained signed original effect unresolved.
    tx.commit()
        .await
        .map_err(|_| "CIGL reconciliation source release failed")?;
    if state == TargetState::XdsPending {
        plane.wait_for_ack(target).await?;
    }
    let Some(mut replay_fence) =
        reconciliation_source_fence(pool, config, work, plane, capsule_digest, true).await?
    else {
        return Ok(());
    };
    if now_ms()?.saturating_mul(1_000_000) >= capsule.hard_expiry_ns {
        return Err("target observed capsule expired".into());
    }
    data_refresh::refresh_before_reconciled_observation(
        &mut replay_fence,
        config,
        work,
        capsule_digest,
        &capsule,
        &sources.artifacts,
    )
    .await?;
    plane
        .fleet
        .replay_canonical_activation(&identity, signed_receipt, &activation_token)
        .map_err(|_| "CIGL reconciliation activation proof rejected")?;
    replay_fence
        .commit()
        .await
        .map_err(|_| "CIGL reconciliation replay fence release failed")?;
    let observed = wait_for_observation(
        config,
        target,
        capsule_digest,
        capsule.generation,
        receipt.agent_sequence,
        receipt.observed_at_ns,
        capsule.hard_expiry_ns,
    )
    .await?;
    // A request observation proves the exact historical occurrence, not
    // permission to converge after a concurrent source withdrawal or expiry.
    let Some(tx) =
        reconciliation_source_fence(pool, config, work, plane, capsule_digest, true).await?
    else {
        return Ok(());
    };
    if now_ms()?.saturating_mul(1_000_000) >= capsule.hard_expiry_ns {
        return Err("target observed capsule expired".into());
    }
    plane
        .fleet
        .observe_request_generation(&identity, capsule_digest.clone())
        .map_err(|_| "CIGL reconciliation request observation rejected")?;
    plane
        .fleet
        .heartbeat(&identity, capsule_digest.clone(), observed)
        .map_err(|_| "CIGL reconciliation heartbeat rejected")?;
    if plane
        .fleet
        .derive_state(target, observed)
        .map_err(|_| "CIGL reconciliation convergence rejected")?
        != TargetState::ActiveMatched
    {
        return Err("CIGL reconciliation convergence rejected".into());
    }
    tx.commit()
        .await
        .map_err(|_| "CIGL reconciliation source release failed".into())
}

pub(super) struct PreparedActivation {
    pub(super) sources: VerifiedProfileActivation,
    fence: Transaction<'static, Postgres>,
}
impl PreparedActivation {
    pub(super) async fn rollback(self) -> WorkerResult<()> {
        self.fence
            .rollback()
            .await
            .map_err(|_| "CIGL source fence rollback failed".into())
    }

    pub(super) async fn release(self) -> WorkerResult<()> {
        self.fence
            .commit()
            .await
            .map_err(|_| "CIGL source fence release failed".into())
    }
}

pub(super) async fn prepare(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
) -> WorkerResult<Option<PreparedActivation>> {
    let transition = openpc_fleet_controller::cigl_publication::profile_activation::observe_configuration_transition(
        pool, &work.participant_id, &work.privacy_domain_id, &config.worker_id, &work.work_id,
    ).await.map_err(|_| "CIGL transition lifecycle admission rejected")?
        .into_admission().map_err(str::to_owned)?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "CIGL activation source transaction unavailable")?;
    let result: WorkerResult<Option<VerifiedProfileActivation>> = async {
    sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),'ACT-CIGL_ANALYSES_READ_RESOURCE-V1',false)")
        .bind(&work.participant_id).bind(&work.privacy_domain_id).execute(&mut *tx).await
        .map_err(|_| "CIGL activation source scope rejected")?;
    // Do not retain a work-row lock: the durable STARTED owner must commit its
    // own transaction before target contact. It checks the same live lease.
    let profiled: bool = sqlx::query_scalar(r#"select generation.cigl_profile_selection is not null
      from control.configuration_work work join control.runtime_configuration_generation generation
       on generation.runtime_configuration_generation_id=work.runtime_configuration_generation_id
        and generation.participant_id=work.participant_id and generation.privacy_domain_id=work.privacy_domain_id
      where work.configuration_work_id=$1::text::uuid and work.work_kind='RUNTIME_ACTIVATION'
       and work.state='LEASED' and work.lease_owner=$2 and work.lease_until>clock_timestamp()"#)
        .bind(&work.work_id).bind(&config.worker_id).fetch_one(&mut *tx).await
        .map_err(|_| "CIGL activation lease rejected")?;
    if !profiled {
        return Ok(None);
    }
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    let predecessor = work
        .predecessor_digest
        .as_ref()
        .ok_or("CIGL predecessor unavailable")?;
    let generation = work
        .generation_digest
        .as_ref()
        .ok_or("CIGL generation unavailable")?;
    let installed = cigl_profile::load_installed_sources(config, target, predecessor)
        .map_err(|_| "CIGL installed sources rejected")?;
    let key = PurposeSigner::from_secret_bytes(
        pc_policy_core::cigl::profile::publication::PURPOSE,
        config.fleet_key,
    )
    .map_err(|_| "CIGL compilation trust rejected")?
    .verifier()
    .sec1_bytes();
    let sources = openpc_fleet_controller::cigl_publication::profile_activation::prepare_activation_with_transition(
        &mut tx, &installed.borrowed(), &key, &work.work_id, transition.as_ref(),
    )
        .await
        .map_err(|error| {
            eprintln!("{{\"boundary\":\"cigl_activation_source\",\"pc_code\":\"{}\"}}", error.pc_code());
            "CIGL approved activation sources rejected"
        })?;
    sources
        .require_work(&work.work_id, generation, predecessor)
        .map_err(|_| "CIGL activation identity rejected")?;
    Ok(Some(sources))
    }.await;
    match result {
        Ok(Some(sources)) => Ok(Some(PreparedActivation { sources, fence: tx })),
        result => {
            tx.rollback()
                .await
                .map_err(|_| "CIGL source transaction rollback failed")?;
            result.map(|_| None)
        }
    }
}

#[cfg(test)]
mod recovery_lifetime_tests {
    use super::*;
    use openpc_runtime_agent::{RuntimeActivationToken, TargetActivationReceipt};
    use serde_json::json;

    #[test]
    fn expired_original_requires_valid_effect_custody_and_live_original_still_requires_confirmation()
     {
        let mut work = super::super::tests::work();
        let digest = work.policy().unwrap().generation_digest.clone();
        let mut value = json!({
            "capsule_id":work.generation_id,"lifecycle_mode":1,"target_runtime_id":work.target_id,
            "fleet_id":"fixture-fleet","generation":1,"previous_capsule_digest":null,
            "emergency_deny_generation":0,"issued_at_ns":0,"not_before_ns":50,
            "hard_expiry_ns":1000,"signer_id":"fixture-control",
            "artifact_components":[{"component_id":"fixture.component","component_type":"fixture",
            "content_digest":digest,"semantic_digest":digest,"schema_id":1,"schema_version":1,"size_bytes":1,"required":true}]
        });
        for key in [
            "contract_set_manifest_digest",
            "schema_registry_digest",
            "cose_purpose_registry_digest",
            "complete_component_set_digest",
            "identity_snapshot_manifest_digest",
            "policy_bundle_digest",
            "semantic_model_digest",
            "named_set_registry_digest",
            "blocklist_digest",
            "policy_fact_state_digest",
            "routing_snapshot_digest",
            "provider_certification_registry_digest",
            "mrpc_runtime_profile_digest",
            "dynamic_event_profile_digest",
            "rpc_invocation_profile_digest",
            "capability_registry_digest",
            "request_form_registry_digest",
            "error_registry_digest",
            "evidence_admission_profile_digest",
        ] {
            value[key] = json!(digest);
        }
        let capsule: RuntimeCapsule = serde_json::from_value(value).unwrap();
        let actual = capsule.digest().unwrap();
        work.predecessor_digest = None;
        let token = RuntimeActivationToken {
            token_id: uuid::Uuid::now_v7().to_string(),
            target_runtime_id: work.target_id.clone().unwrap(),
            occurrence_id: work.occurrence_id.clone().unwrap_or(work.work_id.clone()),
            desired_generation_digest: actual.clone(),
            xds_version_digest: work.xds_version_digest.clone().unwrap(),
            expected_previous_generation_digest: None,
            issued_at_ns: 100,
            expires_at_ns: 250,
        };
        let receipt = TargetActivationReceipt {
            receipt_id: uuid::Uuid::now_v7().to_string(),
            target_runtime_id: capsule.target_runtime_id.clone(),
            capsule_digest: actual.clone(),
            contract_set_manifest_digest: capsule.contract_set_manifest_digest.clone(),
            complete_component_set_digest: capsule.complete_component_set_digest.clone(),
            status: 1,
            reason_code: "ACTIVE_LOCAL".into(),
            observed_at_ns: 200,
            agent_sequence: 1,
            signer_id: "openpc-local-agent-signer".into(),
        };
        let control = RuntimeWireSigner::from_secret_bytes([31; 32]).unwrap();
        let agent = RuntimeWireSigner::from_secret_bytes([33; 32]).unwrap();
        let token = control
            .verifier()
            .verify_activation_token(&control.sign_activation_token(&token).unwrap())
            .unwrap();
        let receipt = agent
            .verifier()
            .verify_receipt(&agent.sign_receipt(&receipt).unwrap())
            .unwrap();
        let check =
            |w: &ClaimedWork, t: &RuntimeActivationToken, r: &TargetActivationReceipt, now| {
                recovered_activation_expired(w, &capsule, t, r, &actual, now)
            };
        assert_eq!(check(&work, &token, &receipt, 999), Ok(false));
        assert_eq!(check(&work, &token, &receipt, 1000), Ok(true));
        assert_eq!(check(&work, &token, &receipt, 2000), Ok(true));
        assert!(check(&work, &token, &receipt, 199).is_err());
        for field in [
            "target",
            "generation",
            "predecessor",
            "policy",
            "occurrence",
            "xds",
        ] {
            let mut changed = work.clone();
            match field {
                "target" => changed.target_id = Some(uuid::Uuid::now_v7().to_string()),
                "generation" => changed.generation_id = Some(uuid::Uuid::now_v7().to_string()),
                "predecessor" => changed.predecessor_digest = Some(Digest::of(b"foreign")),
                "policy" => {
                    changed.policy.as_mut().unwrap().generation_digest = Digest::of(b"foreign")
                }
                "occurrence" => changed.occurrence_id = Some(uuid::Uuid::now_v7().to_string()),
                "xds" => changed.xds_version_digest = Some(Digest::of(b"foreign")),
                _ => unreachable!(),
            }
            assert!(check(&changed, &token, &receipt, 2000).is_err(), "{field}");
        }
        for observed in [49, 99, 250, 1000] {
            let changed = TargetActivationReceipt {
                observed_at_ns: observed,
                ..receipt.clone()
            };
            assert!(check(&work, &token, &changed, 2000).is_err());
        }
        for changed in [
            TargetActivationReceipt {
                status: 2,
                ..receipt.clone()
            },
            TargetActivationReceipt {
                capsule_digest: Digest::of(b"foreign"),
                ..receipt.clone()
            },
            TargetActivationReceipt {
                target_runtime_id: uuid::Uuid::now_v7().to_string(),
                ..receipt.clone()
            },
            TargetActivationReceipt {
                complete_component_set_digest: Digest::of(b"foreign"),
                ..receipt.clone()
            },
        ] {
            assert!(check(&work, &token, &changed, 2000).is_err());
        }
    }
}

#[cfg(test)]
mod lease_retry_tests {
    use super::*;
    use std::{cell::Cell, time::Duration};
    #[tokio::test]
    async fn serialization_abort_retries_same_transaction_closure_but_not_zero_rows() {
        let calls = Cell::new(0);
        let rows = bounded_lease_renewal(
            || {
                let n = calls.get();
                calls.set(n + 1);
                async move { if n == 0 { Err("40001") } else { Ok(1) } }
            },
            |e| *e == "40001",
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(rows, Ok(1));
        assert_eq!(calls.get(), 2);
        calls.set(0);
        let rows = bounded_lease_renewal(
            || {
                calls.set(calls.get() + 1);
                async { Ok::<_, &str>(0) }
            },
            |e| *e == "40001",
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(rows, Ok(0));
        assert_eq!(calls.get(), 1);
    }
    #[tokio::test]
    async fn authority_expiry_and_unknown_sql_fail_without_retry() {
        for error in ["P0001", "57014", "08006", "40P01"] {
            let calls = Cell::new(0);
            let result = bounded_lease_renewal(
                || {
                    calls.set(calls.get() + 1);
                    async move { Err(error) }
                },
                |e| *e == "40001",
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(result, Err(LeaseRenewalFailure::Sql(error)));
            assert_eq!(calls.get(), 1);
        }
    }
    #[tokio::test]
    async fn exhausted_and_stalled_renewals_share_one_absolute_deadline() {
        let started = tokio::time::Instant::now();
        let result = bounded_lease_renewal(
            || async { Err("40001") },
            |e| *e == "40001",
            Duration::from_millis(65),
        )
        .await;
        assert_eq!(result, Err(LeaseRenewalFailure::Deadline));
        assert!(started.elapsed() < Duration::from_millis(300));
        let started = tokio::time::Instant::now();
        let result = bounded_lease_renewal(
            std::future::pending::<std::result::Result<u64, &str>>,
            |e| *e == "40001",
            Duration::from_millis(65),
        )
        .await;
        assert_eq!(result, Err(LeaseRenewalFailure::Deadline));
        assert!(started.elapsed() < Duration::from_millis(300));
    }
}

fn historical_bootstrap_matches(
    old_digest: &Digest,
    suspended: Option<&str>,
    canonical_predecessor: Option<&Digest>,
    settled_work: &str,
    expires_at_ns: u64,
    now_ns: u64,
) -> bool {
    canonical_predecessor == Some(old_digest)
        && suspended == Some(settled_work)
        && expires_at_ns <= now_ns
}
#[cfg(test)]
mod historical_bootstrap_tests {
    use super::*;
    #[test]
    fn expired_descriptor_requires_exact_original_suspension_and_predecessor() {
        let original = Digest::of(b"original");
        let foreign = Digest::of(b"foreign");
        assert!(historical_bootstrap_matches(
            &original,
            Some("settled"),
            Some(&original),
            "settled",
            100,
            100
        ));
        assert!(historical_bootstrap_matches(
            &original,
            Some("settled"),
            Some(&original),
            "settled",
            100,
            101
        ));
        for (suspended, predecessor) in [
            (None, Some(&original)),
            (Some("foreign"), Some(&original)),
            (Some("settled"), None),
            (Some("settled"), Some(&foreign)),
        ] {
            assert!(!historical_bootstrap_matches(
                &original,
                suspended,
                predecessor,
                "settled",
                100,
                101
            ));
        }
    }
    #[test]
    fn live_custody_cannot_use_historical_metadata_recovery() {
        let original = Digest::of(b"original");
        assert!(!historical_bootstrap_matches(
            &original,
            Some("settled"),
            Some(&original),
            "settled",
            100,
            99
        ));
    }
}
