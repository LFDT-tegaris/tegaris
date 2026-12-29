//! Current-source scan on the existing Fleet process. The grant fence also
//! serializes delivery with profile activation, so a stale scan cannot replace
//! the bootstrap of a newer generation. No live target journal is opened here.
use super::*;
use openpc_fleet_controller::{
    cigl_publication::profile_invalidation::{
        SourceRestriction, generation_is_invalidated, generation_restriction, lock_sources,
    },
    runtime_target::{restrict_target_generation, restrict_target_scopes},
};

/// Explicit local delivery ownership, never business permission. Omission keeps
/// the legacy Participant-wide scan. Empty/malformed scopes cannot disable it.
fn configured_targets(value: Option<&str>) -> WorkerResult<Option<Vec<String>>> {
    let Some(value) = value else { return Ok(None) };
    let ids: Vec<String> = value.split(',').map(str::to_owned).collect();
    if ids.is_empty()
        || ids.len() > 256
        || ids.iter().enumerate().any(|(index, text)| {
            !uuid::Uuid::parse_str(text)
                .is_ok_and(|id| id.get_version_num() == 7 && id.to_string() == *text)
                || index > 0 && ids[index - 1] >= *text
        })
    {
        return Err("CIGL invalidation local target scope rejected".into());
    }
    Ok(Some(ids))
}

async fn context(
    pool: &PgPool,
    participant: &str,
    privacy: &str,
) -> WorkerResult<Transaction<'static, Postgres>> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "CIGL invalidation transaction unavailable")?;
    sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),'ACT-CIGL_ANALYSES_READ_RESOURCE-V1',false)")
        .bind(participant).bind(privacy).execute(&mut *tx).await.map_err(|_| "CIGL invalidation scope rejected")?;
    Ok(tx)
}

pub(super) async fn run(
    pool: PgPool,
    participant: String,
    privacy: String,
    fleet_key: [u8; 32],
    source: openpc_fleet_controller::runtime_artifact_source::RuntimeArtifactSourceWorker,
    local: Option<(
        TargetIdentity,
        Arc<openpc_fleet_controller::target_disposition::TargetDispositionStore>,
    )>,
) -> WorkerResult<()> {
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, fleet_key)
        .map_err(|_| "CIGL invalidation trust unavailable")?
        .verifier()
        .sec1_bytes();
    let configured = match env::var("CONTROL_WORKER_CIGL_TARGET_IDS") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err("CIGL invalidation local target scope rejected".into()),
    };
    let local_targets = configured_targets(configured.as_deref())?;
    let mut after = String::new();
    let fleet = RuntimeWireSigner::from_secret_bytes(fleet_key)
        .map_err(|_| "CIGL invalidation runtime trust unavailable")?
        .verifier();
    loop {
        let mut tx = context(&pool, &participant, &privacy).await?;
        let targets: Vec<String> = sqlx::query_scalar(r#"select target.runtime_target_id::text
          from control.runtime_target target where target.runtime_target_id::text>$1
           and ($2::text[] is null or target.runtime_target_id::text=any($2))
           and exists(select 1 from control.runtime_activation_observation observation
            join control.runtime_configuration_generation generation
             on generation.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
              and generation.participant_id=target.participant_id and generation.privacy_domain_id=target.privacy_domain_id
            where observation.runtime_target_id=target.runtime_target_id and observation.participant_id=target.participant_id
             and observation.privacy_domain_id=target.privacy_domain_id
             and generation.state in ('ACTIVE','ACTIVATING') and generation.cigl_profile_selection is not null)
          order by target.runtime_target_id limit 64"#)
            .bind(&after).bind(&local_targets).fetch_all(&mut *tx).await.map_err(|_| "CIGL invalidation targets unavailable")?;
        tx.rollback()
            .await
            .map_err(|_| "CIGL invalidation scan release failed")?;
        for target in &targets {
            let mut tx = context(&pool, &participant, &privacy).await?;
            match source.lock_consumer_scope(&mut tx).await {
                Ok(()) => {}
                Err(openpc_fleet_controller::runtime_artifact_source::SourceCustodyError::Busy) => {
                    tx.rollback()
                        .await
                        .map_err(|_| "CIGL invalidation source release failed")?;
                    continue;
                }
                Err(_) => return Err("CIGL invalidation source custody unavailable".into()),
            }
            // Acquire before reading the file: activation holds this same fence
            // until its observation is durable and the new bootstrap is written.
            lock_sources(&mut tx)
                .await
                .map_err(|_| "CIGL invalidation fence unavailable")?;
            let directory = Path::new("/runtime/target-bootstrap").join(target);
            let mut manifest = read_target_bootstrap(&directory, &public).inspect_err(|error| {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"cigl_invalidation_bootstrap_rejected",
                    "target_id":target,"gate":super::redacted_background_failure(error)})
                );
            })?;
            if manifest.participant_id != participant
                || manifest.privacy_domain_id != privacy
                || manifest.target_runtime_id != *target
            {
                return Err("CIGL invalidation target identity rejected".into());
            }
            let (generation_id, capsule_digest) = manifest
                .target_disposition
                .as_ref()
                .map(|binding| {
                    (
                        binding.source.runtime_configuration_generation_id.as_str(),
                        &binding.source.capsule_digest,
                    )
                })
                .unwrap_or((&manifest.capsule_id, &manifest.capsule_digest));
            let restriction = match generation_is_invalidated(
                &mut tx,
                target,
                generation_id,
                capsule_digest,
            )
            .await
            {
                Ok(true) => {
                    if let Some((peer, store)) = &local
                        && peer.target_id == *target
                    {
                        tx.rollback()
                            .await
                            .map_err(|_| "CIGL native inspection fence release failed")?;
                        let (installed, scoped_writes) = match store.prepare_native_data_installation(peer).await {
                            Ok(Some(data)) if data.manifest == manifest => {
                                let scope = store.data_refresh_installation()?;
                                let capable = tokio::task::block_in_place(|| {
                                    scope.supports_scoped_reads(&data.native)
                                });
                                let scoped_writes = matches!(capable, Ok(true)) && tokio::task::block_in_place(|| {
                                    scope.supports_scoped_writes(&data.native).unwrap_or(false)
                                });
                                let profiles = capable.ok().filter(|value| *value).and_then(|_| {
                                    data.native
                                        .cigl_profiles(&fleet, &manifest.authority_signer_id)
                                        .ok()
                                });
                                (profiles, scoped_writes)
                            }
                            _ => (None, false),
                        };
                        tx = context(&pool, &participant, &privacy).await?;
                        match source.lock_consumer_scope(&mut tx).await {
                            Ok(()) => {}
                            Err(openpc_fleet_controller::runtime_artifact_source::SourceCustodyError::Busy) => {
                                tx.rollback().await.map_err(|_| "CIGL busy scoped restriction fence release failed")?;
                                continue;
                            }
                            Err(_) => return Err("CIGL scoped restriction source unavailable".into()),
                        }
                        lock_sources(&mut tx)
                            .await
                            .map_err(|_| "CIGL scoped restriction fence unavailable")?;
                        if read_target_bootstrap(&directory, &public)? != manifest {
                            tx.rollback()
                                .await
                                .map_err(|_| "CIGL moving target fence release failed")?;
                            continue;
                        }
                        match generation_restriction(
                            &mut tx,
                            target,
                            generation_id,
                            capsule_digest,
                            installed.as_ref(),
                            scoped_writes,
                        )
                        .await
                        {
                            Ok(restriction) => restriction,
                            Err(pc_runtime_types::RuntimeError::GenerationMismatch) => {
                                tx.rollback()
                                    .await
                                    .map_err(|_| "CIGL replaced generation fence release failed")?;
                                continue;
                            }
                            Err(_) => {
                                return Err("CIGL scoped restriction sources unavailable".into());
                            }
                        }
                    } else {
                        SourceRestriction::Generation
                    }
                }
                Ok(false) => SourceRestriction::Current,
                Err(pc_runtime_types::RuntimeError::GenerationMismatch) => {
                    tx.rollback()
                        .await
                        .map_err(|_| "CIGL replaced generation fence release failed")?;
                    continue;
                }
                Err(_) => return Err("CIGL invalidation sources unavailable".into()),
            };
            if !matches!(restriction, SourceRestriction::Current) {
                record_bootstrap_source_restriction(
                    &mut tx,
                    &source,
                    &manifest,
                    "cigl-invalidation",
                )
                .await?;
            }
            let now = now_ms()?.saturating_mul(1_000_000);
            let until = now.saturating_add(300_000_000_000);
            let delivery = match restriction {
                SourceRestriction::Generation => {
                    restrict_target_generation(&manifest, fleet_key, now, until)
                }
                SourceRestriction::ScopedGrants(keys) => {
                    restrict_target_scopes(&manifest, fleet_key, &keys, now, until)
                }
                SourceRestriction::Current => {
                    restrict_target_scopes(&manifest, fleet_key, &BTreeSet::new(), now, until)
                }
            };
            if let Some(delivery) =
                delivery.map_err(|_| "CIGL invalidation restriction rejected")?
            {
                manifest.emergency_delivery = Some(delivery);
                write_target_bootstrap(&directory, manifest, fleet_key)?;
            }
            tx.rollback()
                .await
                .map_err(|_| "CIGL invalidation source release failed")?;
        }
        if targets.len() < 64 {
            after.clear();
            tokio::time::sleep(Duration::from_secs(5)).await;
        } else {
            after = targets.last().expect("nonempty page").clone();
        }
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    const FIRST: &str = "01a12a3e-2405-7f99-b2cf-d99427d706d2";
    const SECOND: &str = "01a12f1c-a51d-7165-a588-da25426b5eab";
    #[test]
    fn legacy_scan_and_explicit_owned_targets_are_distinct() {
        assert_eq!(configured_targets(None).unwrap(), None);
        assert_eq!(
            configured_targets(Some(SECOND)).unwrap(),
            Some(vec![SECOND.to_owned()])
        );
        assert_eq!(
            configured_targets(Some(&format!("{FIRST},{SECOND}"))).unwrap(),
            Some(vec![FIRST.to_owned(), SECOND.to_owned()])
        );
    }
    #[test]
    fn malformed_empty_duplicate_or_noncanonical_scope_fails_closed() {
        for input in [
            String::new(),
            " ".into(),
            format!("{SECOND},{FIRST}"),
            format!("{SECOND},{SECOND}"),
            format!("{SECOND},"),
            SECOND.to_uppercase(),
            "00000000-0000-4000-8000-000000000001".into(),
            std::iter::repeat_n(SECOND, 257)
                .collect::<Vec<_>>()
                .join(","),
        ] {
            assert!(configured_targets(Some(&input)).is_err(), "{input}");
        }
    }
}
