//! Normal PTV/Identity publication installation through the existing native
//! preparation, ADS ACK, activation and signed request-observation owners.
use super::*;
use openpc_fleet_controller::canonical_target::PreparedCanonicalTarget;
use openpc_fleet_controller::runtime_data_refresh::{
    PreparedDataSources, VerifiedDataRefreshEffect, VerifiedDataSnapshot,
};
use openpc_runtime_agent::{RuntimeWireVerifier, data_refresh::DataRefreshLineage};
use pc_runtime_types::RuntimeError;
#[path = "data_refresh/allocation.rs"]
mod allocation;
pub(super) use allocation::{
    activation_allocation_source, publish_allocation_bootstrap,
    refresh_before_reconciled_observation,
};
#[path = "data_refresh/sources.rs"]
mod sources;

const SOURCE_FENCE_RETRY_BUDGET: Duration = Duration::from_secs(5);

struct PendingObservation {
    target: String,
    digest: Digest,
    generation: u64,
    signer: String,
}
#[derive(Default)]
pub(super) struct Installer {
    pending: Option<PendingObservation>,
    effect_uncertain: bool,
    attempted: Option<Arc<PreparedCanonicalTarget>>,
    last_error: Option<String>,
    capacity_retry: Option<std::time::Instant>,
    phase: &'static str,
    attempt_id: Option<uuid::Uuid>,
    phase_started: Option<std::time::Instant>,
}
impl Installer {
    pub(super) async fn tick(&mut self, pool: &PgPool, config: &Config, plane: &RuntimePlane) {
        if self.capacity_retry.is_some_and(|until| std::time::Instant::now() < until)
            && self.pending.is_none() && !self.effect_uncertain && self.attempted.is_none()
        {
            return;
        }
        self.capacity_retry = None;
        self.attempt_id = Some(uuid::Uuid::now_v7());
        self.phase_started = None;
        self.step("reconcile");
        if self.effect_uncertain {
            // Reconcile the original native receipt/bootstrap and Control head.
            // Restoration issues no replacement token or serving acknowledgement.
            match settled_transport::restore(pool, config, plane).await {
                // Readback can precede a delayed original native call. Keep
                // reconciliation pending until a verified next preparation
                // fences that token, or its original effect is committed.
                Ok(()) => (),
                Err(error) => {
                    self.report(&error);
                    return;
                }
            }
        }
        match self.install(pool, config, plane).await {
            Ok(()) => {
                self.trace("COMPLETE");
                self.phase_started = None;
                self.last_error = None;
            }
            Err(error) => self.report(&error),
        }
    }
    fn trace(&self, status: &str) {
        eprintln!(
            "{}",
            serde_json::json!({"event":"runtime_data_installation_step",
            "attemptId":self.attempt_id,"phase":self.phase,"status":status,
            "elapsedMs":self.phase_started.map(|at|at.elapsed().as_millis()),
            "effectUncertain":self.effect_uncertain})
        );
    }
    fn step(&mut self, phase: &'static str) {
        if self.phase_started.is_some() {
            self.trace("COMPLETE");
        }
        self.phase = phase;
        self.phase_started = Some(std::time::Instant::now());
        self.trace("START");
    }
    fn report(&mut self, error: &str) {
        self.trace("FAILED");
        let key = format!("{}:{error}", self.phase);
        if self.last_error.as_ref() != Some(&key) {
            eprintln!(
                "{}",
                serde_json::json!({"event":"runtime_data_installation_pending",
                "level":"warn","reason":error,"phase":self.phase,"attemptId":self.attempt_id,
                "effectUncertain":self.effect_uncertain,
                "observationCommitted":self.phase == "cleanup"})
            );
            self.last_error = Some(key);
        }
    }

    async fn install(
        &mut self,
        pool: &PgPool,
        config: &Config,
        plane: &RuntimePlane,
    ) -> WorkerResult<()> {
        self.step("pending_observation");
        if let Some(pending) = &self.pending {
            let now = now_ms()?;
            let acknowledgement = openpc_fleet_controller::runtime_target_observation::read(
                &Path::new("/runtime/target-bootstrap").join(&pending.target),
                &plane.runtime_agent_public_key,
                &pending.target,
                &pending.signer,
                &pending.digest,
                pending.generation,
                now.saturating_mul(1_000_000),
            )
            .map_err(|_| "data refresh request observation rejected")?;
            // Missing serving acknowledgement is not a prerequisite for fresh
            // source installation: a superseded data head can never earn it.
            // Keep the actual receipt recorded and serving fenced meanwhile.
            let current = plane
                .fleet
                .request_observation_is_current(&pending.target, &pending.digest)
                .map_err(|_| "data refresh observation owner unavailable")?;
            if acknowledgement.is_some() && !current {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"runtime_data_observation_superseded",
                    "attemptId":self.attempt_id,"targetId":pending.target,"generation":pending.generation})
                );
            }
            if let Some(ack) = acknowledgement.filter(|_| current) {
                let peer = plane.target_identity(&pending.target)?;
                plane
                    .fleet
                    .observe_request_generation(&peer, pending.digest.clone())
                    .map_err(|_| "data refresh request generation rejected")?;
                plane
                    .fleet
                    .heartbeat(
                        &peer,
                        pending.digest.clone(),
                        ack.acknowledged_at_ns / 1_000_000,
                    )
                    .map_err(|_| "data refresh heartbeat rejected")?;
                if plane
                    .fleet
                    .derive_state(&pending.target, now)
                    .map_err(|_| "data refresh convergence rejected")?
                    != TargetState::ActiveMatched
                {
                    return Err("data refresh target not matched".into());
                }
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"runtime_data_installation_observed","targetId":pending.target,
                "generation":pending.generation,"capsuleDigest":pending.digest})
                );
                self.pending = None;
            }
        }
        self.step("prepare_sources");
        // The configured single target may not exist during initial setup.
        let pem = match fs::read(&plane.config.target_client_certificate) {
            Ok(pem) => pem,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("data refresh target identity unavailable".into()),
        };
        let peer = runtime_tls::target_identity_from_pem(&pem)
            .map_err(|_| "data refresh target identity rejected")?;
        let Some(store) = &plane.disposition else {
            return Ok(());
        };
        // Ordinary work remains exclusive. Only the native owner may decide
        // whether a newer data-only candidate can supersede failed staging.
        if retained_target::defer_for_data_preparation(config, &peer.target_id)? {
            return Err(RUNTIME_ARTIFACT_BUSY.into());
        }
        self.step("data_source_snapshot");
        let Some(native) = store.prepare_native_data_installation(&peer).await? else {
            return Ok(());
        };
        let active_digest = native
            .native
            .capsule()
            .digest()
            .map_err(|_| "data refresh active digest unavailable")?;
        let mut replaced = None;
        if let Some(attempted) = self.attempted.as_ref() {
            if attempted
                .capsule_digest()
                .map_err(|_| "data refresh attempt digest unavailable")?
                == active_digest
            {
                plane
                    .fleet
                    .replay_canonical_activation(
                        &peer,
                        native.native.activation_receipt(),
                        native.native.activation_token(),
                    )
                    .map_err(|_| "data refresh committed activation proof rejected")?;
                self.pending = Some(PendingObservation {
                    target: peer.target_id.clone(),
                    digest: active_digest,
                    generation: native.native.capsule().generation,
                    signer: native.manifest.agent_signer_id.clone(),
                });
                self.attempted = None;
                self.effect_uncertain = false;
                return Ok(());
            }
            replaced = Some(Arc::clone(attempted));
        }
        self.step("allocation_refresh");
        if allocation::refresh(pool, config, &native).await? {
            return Ok(());
        }
        self.step("fact_publication");
        let data = store.finish_native_data_installation(native).await?;
        let now = now_ms()?.saturating_mul(1_000_000);
        self.step("identity_publication");
        let identity = load_identity_publication(pool, config, &peer.target_id, now).await?;
        let signer = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
            .map_err(|_| "data refresh signer unavailable")?;
        let verifier = signer.verifier();
        self.step("assemble_candidate");
        let Some(candidate) =
            sources::assemble(pool, config, &data, identity, &verifier, now).await?
        else {
            return Ok(());
        };
        // The installed effect may come from policy activation or cold ADS
        // restoration, not just this installer's pending refresh. Authenticate
        // its receipt against Fleet's exact desired generation and ACK barrier
        // before deriving convergence. An unobserved effect becomes mismatch,
        // never a fabricated serving observation, and can receive fresh data.
        if replaced.is_none()
            && matches!(
                plane
                    .fleet
                    .state(&peer.target_id)
                    .map_err(|_| "data refresh Fleet state unavailable")?,
                TargetState::XdsAckedNotActive | TargetState::Activating
            )
        {
            plane
                .fleet
                .replay_canonical_activation(
                    &peer,
                    data.native.activation_receipt(),
                    data.native.activation_token(),
                )
                .map_err(|_| "data refresh installed activation proof rejected")?;
            plane
                .fleet
                .derive_state(&peer.target_id, now / 1_000_000)
                .map_err(|_| "data refresh unobserved state unavailable")?;
        }
        self.step("artifact_capacity");
        let required = data.native.staged_bytes(&candidate.artifacts)
            .map_err(|_| "artifact capacity accounting overflow")?;
        if required > config.artifact_capacity_bytes {
            // No staging or token issuance was attempted. Poll for changed
            // inputs at a bounded interval without delaying reconciliation.
            self.capacity_retry = Some(std::time::Instant::now() + Duration::from_secs(10));
            return Err(format!(
                "artifact capacity exceeded generation={} requiredBytes={required} capacityBytes={}",
                candidate.capsule.generation, config.artifact_capacity_bytes
            ));
        }
        let capsule = &candidate.capsule;
        let signed = signer
            .sign_capsule(capsule)
            .map_err(|_| "data refresh capsule signing rejected")?;
        let installation = store.data_refresh_installation()?;
        self.step("prepare_source_custody");
        let prepared_sources = store
            .prepare_refresh_sources(
                &peer,
                &signed,
                &candidate.artifacts,
                &candidate.lineage,
                candidate.provider_evidence.as_ref(),
                data.publication.as_ref(),
                data.manifest
                    .target_disposition
                    .as_ref()
                    .ok_or("data refresh disposition absent")?,
                &data,
            )
            .await?;
        self.step("bootstrap_and_coordinator");
        let mut manifest = data.manifest.clone();
        manifest.artifact_capacity_bytes = Some(config.artifact_capacity_bytes);
        manifest.capsule_id = capsule.capsule_id.clone();
        manifest.capsule_generation = capsule.generation;
        manifest.capsule_digest = capsule
            .digest()
            .map_err(|_| "data refresh digest rejected")?;
        manifest.data_refresh = Some(candidate.lineage.clone());
        let signed_bootstrap = openpc_fleet_controller::runtime_target::encode_target_bootstrap(
            manifest.clone(),
            config.fleet_key,
        )?;
        let freshness = RevocationFreshnessLease {
            lease_id: format!("{}:freshness", capsule.capsule_id),
            target_runtime_id: peer.target_id.clone(),
            fleet_id: capsule.fleet_id.clone(),
            lease_generation: data.native.next_freshness_generation(),
            minimum_emergency_generation: capsule.emergency_deny_generation,
            issued_at_ns: capsule.not_before_ns,
            expires_at_ns: capsule.hard_expiry_ns,
            protected_class_set_digest: manifest.protected_class_set_digest.clone(),
            signer_id: capsule.signer_id.clone(),
        };
        let coordinator = Arc::new(
            CanonicalTargetCoordinator::for_data_refresh(
                Arc::clone(&plane.fleet),
                installation
                    .client()
                    .map_err(|_| "data refresh transport unavailable")?,
                plane.ads.clone(),
                signer
                    .sign_freshness_lease(&freshness)
                    .map_err(|_| "data refresh freshness signing rejected")?,
                signed_bootstrap,
                candidate.lineage.clone(),
            )
            .map_err(|_| "data refresh coordinator rejected")?,
        );
        let occurrence = capsule.capsule_id.clone();
        let (configured, _) = candidate
            .lineage
            .verify_historical_base(&verifier, capsule)
            .map_err(|_| "data refresh configured activation rejected")?;
        let listener = ProtectedListenerConfig {
            event_socket_lifetime_ms: candidate.event_socket_lifetime_ms,
            target_id: &peer.target_id,
            capsule_id: &configured.capsule_id,
            capsule_generation: configured.generation,
            request_timeout_ms: candidate.request_timeout_ms,
            bind_address: &plane.config.protected_bind,
            port: plane.config.protected_port,
            pds_socket: &plane.config.pds_socket,
            broker_socket: &plane.config.broker_socket,
            certificate_file: &plane.config.protected_certificate,
            private_key_file: &plane.config.protected_key,
            workload_ca_file: &plane.config.workload_ca,
        };
        // The restricted client is synchronous; run outside the async executor.
        let preparation_now = now_ms()?.saturating_mul(1_000_000);
        self.step("native_preparation");
        let preparation = tokio::task::block_in_place(|| {
            coordinator.prepare_replacing(
                signed.clone(),
                candidate.artifacts,
                &occurrence,
                listener,
                preparation_now,
                replaced.as_deref(),
            )
        });
        let prepared = match preparation {
            Ok(prepared) => Arc::new(prepared),
            Err(error) => {
                if matches!(
                    error,
                    RuntimeError::GenerationMismatch | RuntimeError::Replay
                ) {
                    self.effect_uncertain = true;
                }
                return Err(format!(
                    "data refresh preparation rejected: {}",
                    error.pc_code()
                ));
            }
        };
        // This exact predecessor was still active when native staging committed;
        // an earlier token can no longer change it after this preparation.
        self.attempted = None;
        self.effect_uncertain = false;
        eprintln!(
            "{}",
            serde_json::json!({"event":"runtime_data_prepared",
            "attemptId":self.attempt_id,"targetId":peer.target_id,"refreshId":capsule.capsule_id,
            "capsuleDigest":manifest.capsule_digest,"generation":capsule.generation,
            "expiresAtNs":capsule.hard_expiry_ns.to_string(),"nativeInvoked":false})
        );
        let retained = async {
            self.step("ads_ack");
            plane.wait_for_ack(&peer.target_id).await?;
            self.step("source_fences");
            let remaining = Duration::from_nanos(
                capsule
                    .hard_expiry_ns
                    .saturating_sub(now_ms()?.saturating_mul(1_000_000)),
            );
            let deadline = tokio::time::Instant::now() + SOURCE_FENCE_RETRY_BUDGET.min(remaining);
            let fence_started = std::time::Instant::now();
            let attempt_id = self.attempt_id;
            let trace_fence = |phase: &str, status: &str| {
                eprintln!("{}",serde_json::json!({"event":"runtime_data_source_fence_step",
                    "attemptId":attempt_id,"refreshId":capsule.capsule_id,"targetId":peer.target_id,
                    "phase":phase,"status":status,"sinceFenceStartMs":fence_started.elapsed().as_millis()}));
            };
            // Retain the same native preparation and ACK during ordinary source
            // contention. Rebuilding a new capsule here strands the still-valid
            // preparation and loses the completed ACK barrier.
            retry_prepared_effect_boundary(deadline, || async {
                // Credential authority precedes the exclusive source fences.
                trace_fence("credential_discovery_fence","START");
                let discovery =
                    discovery::ActivationDiscovery::fence(pool, config, &peer.target_id).await?;
                trace_fence("credential_discovery_fence","COMPLETE");
                trace_fence("control_transaction","START");
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|_| "data refresh transaction unavailable")?;
                trace_fence("control_transaction","COMPLETE");
                trace_fence("request_context","START");
                set_context(&mut tx, config).await?;
                trace_fence("request_context","COMPLETE");
                trace_fence("retain_current_sources","START");
                let mut held = prepared_sources.retain(&mut tx).await.map_err(|error| {
                    if error == openpc_fleet_controller::target_disposition::TARGET_DISPOSITION_BUSY
                    {
                        RUNTIME_ARTIFACT_BUSY.to_owned()
                    } else {
                        error
                    }
                })?;
                trace_fence("retain_current_sources","COMPLETE");
                trace_fence("revalidate_retained_sources","START");
                held.revalidate().await?;
                trace_fence("revalidate_retained_sources","COMPLETE");
                Ok::<_, String>((tx, held, discovery))
            })
            .await
        }
        .await;
        let (mut tx, mut held, discovery) = match retained {
            Ok(sources) => sources,
            Err(error) => {
                // No activation token has been issued. Retire Fleet readiness.
                // Native custody decides whether a later data successor may
                // replace staging; it requires its own exact ACK and token.
                let _ = coordinator.fail_before_activation(&prepared);
                return Err(error);
            }
        };
        // The connection fence can reject without invoking the native action.
        // Only entering that action makes its outcome potentially uncertain.
        self.step("native_activation");
        let activation = tokio::task::block_in_place(|| {
            discovery.activate(plane, &peer.target_id, || {
                let activation_now = now_ms()?.saturating_mul(1_000_000);
                self.effect_uncertain = true;
                self.attempted = Some(Arc::clone(&prepared));
                coordinator
                    .activate(&prepared, activation_now)
                    .map_err(|error| {
                        format!("data refresh activation rejected: {}", error.pc_code())
                    })
            })
        });
        let receipt = match activation {
            Ok(receipt) => receipt,
            Err(error) => {
                if !self.effect_uncertain {
                    // No token was issued and no native activation was called.
                    // Retire Fleet readiness using its existing guarded path;
                    // native preparation keeps its normal custody and expiry.
                    let _ = coordinator.fail_before_activation(&prepared);
                }
                return Err(error);
            }
        };
        let effect = VerifiedDataRefreshEffect::verify(
            &verifier,
            &RuntimeWireVerifier::from_public_key_bytes(&plane.runtime_agent_public_key)
                .map_err(|_| "data refresh receipt trust rejected")?,
            &manifest.agent_signer_id,
            &data.manifest.capsule_digest,
            prepared.xds_version(),
            signed,
            prepared
                .issued_activation_token()
                .map_err(|_| "data refresh actual token unavailable")?,
            receipt,
            candidate.lineage,
        )
        .map_err(|_| "data refresh native effect rejected")?;
        self.step("observation");
        held.record_effect(&mut tx, &effect).await?;
        self.step("observation_commit");
        tx.commit()
            .await
            .map_err(|_| "data refresh observation commit uncertain")?;
        self.pending = Some(PendingObservation {
            target: peer.target_id,
            digest: manifest.capsule_digest,
            generation: capsule.generation,
            signer: manifest.agent_signer_id,
        });
        self.attempted = None;
        self.effect_uncertain = false;
        self.step("cleanup");
        let data_release = held.release().await;
        eprintln!(
            "{}",
            serde_json::json!({"event":"runtime_data_cleanup_step","attemptId":self.attempt_id,
            "refreshId":capsule.capsule_id,"phase":"data_source_release","status":if data_release.is_ok(){"COMPLETE"}else{"FAILED"}})
        );
        let discovery_release = discovery.release().await;
        eprintln!(
            "{}",
            serde_json::json!({"event":"runtime_data_cleanup_step","attemptId":self.attempt_id,
            "refreshId":capsule.capsule_id,"phase":"discovery_release","status":if discovery_release.is_ok(){"COMPLETE"}else{"FAILED"}})
        );
        data_release?;
        discovery_release?;
        eprintln!(
            "{}",
            serde_json::json!({"event":"runtime_data_installation_committed",
            "refreshId":capsule.capsule_id,"generation":capsule.generation,"policyChanged":false,"requestObserved":false})
        );
        Ok(())
    }
}
