//! Signed bootstrap cutover and a bounded, non-serving data installation phase.
//! Policy/source admission remains with Fleet and the current Control owner.
use super::*;

type ActiveRoutes = Arc<std::sync::RwLock<Arc<connections::Routes>>>;
use crate::runtime_target::{verify_target_bootstrap_wire, write_verified_target_bootstrap};
use openpc_runtime_agent::{
    RuntimeWireSigner, RuntimeWireVerifier,
    data_refresh::{DataRefreshHost, DataRefreshHostFence},
};
use pc_runtime_types::target_disposition::TargetDispositionAction;
use tokio::sync::{RwLock, RwLockWriteGuard};

pub(super) struct Session {
    pub host: Arc<Host>,
    stop: tokio::sync::watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<RuntimeResult<()>>>,
}
impl Session {
    pub(super) async fn start(
        config: &TargetConfig,
        manifest: &TargetBootstrapManifest,
        public: &[u8],
        agent: Arc<RuntimeAgent>,
        mut policy: UnixSocketPolicy,
        routes: Option<ActiveRoutes>,
    ) -> TargetResult<Self> {
        let host = Host::new(config, manifest, public, routes)?;
        policy.envoy_uid = policy.owner_uid; // Authenticated native Control process, not the Envoy peer.
        let listener =
            OwnedUnixListener::bind(&config.pds_socket.with_file_name("ptv-data.sock"), policy)
                .await
                .map_err(|_| "target data refresh socket rejected")?;
        let limits = openpc_runtime_agent::data_refresh::DataRefreshLimits {
            maximum_message_bytes: 16 * 1024 * 1024,
            timeout_ms: 10_000,
        };
        let (stop, receiver) = tokio::sync::watch::channel(false);
        let owner: Arc<dyn DataRefreshHost> = host.clone();
        let task = tokio::spawn(openpc_runtime_agent::data_refresh::serve_data_refresh(
            listener, agent, owner, limits, receiver,
        ));
        Ok(Self {
            host,
            stop,
            task: Some(task),
        })
    }
    pub(super) async fn failed(&mut self) -> RuntimeResult<()> {
        let result = self
            .task
            .as_mut()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .await;
        self.task = None;
        result.map_err(|_| RuntimeError::RuntimeUnavailable)??;
        Err(RuntimeError::RuntimeUnavailable)
    }
    pub(super) async fn shutdown(mut self) -> TargetResult<()> {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|_| "target data refresh drain failed")?
                .map_err(|_| "target data refresh owner stopped")?;
        }
        Ok(())
    }
}

pub(super) struct LiveManifest {
    pub manifest: TargetBootstrapManifest,
    pending_until: Option<std::time::Instant>,
}
pub(super) struct Host {
    pub live: Arc<RwLock<LiveManifest>>,
    directory: PathBuf,
    public: Vec<u8>,
    agent_public: Vec<u8>,
    routes: Option<ActiveRoutes>,
    staged_routes: std::sync::Mutex<Option<Arc<connections::Routes>>>,
    target_id: String,
    provider_directory: PathBuf,
    runtime_root: PathBuf,
}
impl Host {
    pub(super) fn new(
        config: &TargetConfig,
        manifest: &TargetBootstrapManifest,
        public: &[u8],
        routes: Option<ActiveRoutes>,
    ) -> TargetResult<Arc<Self>> {
        let agent_public = RuntimeWireSigner::from_secret_bytes(read_key(&config.agent_key_file)?)
            .map_err(|_| "data refresh receipt trust unavailable")?
            .verifier()
            .public_key_bytes();
        Ok(Arc::new(Self {
            live: Arc::new(RwLock::new(LiveManifest {
                manifest: manifest.clone(),
                pending_until: None,
            })),
            directory: config.bootstrap_directory.clone(),
            public: public.to_vec(),
            agent_public,
            routes,
            staged_routes: std::sync::Mutex::new(None),
            target_id: config.target_id.clone(),
            provider_directory: config.provider_directory.clone(),
            runtime_root: config.runtime_root.clone(),
        }))
    }
}
struct Fence<'a> {
    host: &'a Host,
    live: RwLockWriteGuard<'a, LiveManifest>,
    next: TargetBootstrapManifest,
    wire: Vec<u8>,
    previous_digest: Digest,
    next_routes: Option<Arc<connections::Routes>>,
}
fn binding_rejected(_: impl std::fmt::Debug) -> RuntimeError {
    RuntimeError::GenerationMismatch
}
impl DataRefreshHost for Host {
    fn prepare_transport(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &std::collections::BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<()> {
        let Some(routes) = &self.routes else {
            return Ok(());
        };
        let slot = {
            let current = routes.read().map_err(binding_rejected)?;
            if current.matches(capsule) {
                return Ok(());
            }
            1 - current.slot
        };
        let manifest = self.live.blocking_read().manifest.clone();
        let (routing, certification) = connections::decode_routes(capsule, artifacts, &manifest)?;
        let mut staged = self.staged_routes.lock().map_err(binding_rejected)?;
        if staged
            .as_ref()
            .is_some_and(|routes| routes.matches(capsule))
        {
            return Ok(());
        }
        *staged = None;
        let next = tokio::runtime::Handle::current()
            .block_on(connections::Routes::prepare(
                &self.target_id,
                &self.provider_directory,
                &self.runtime_root,
                &manifest,
                capsule,
                &routing,
                &certification,
                slot,
            ))
            .map_err(binding_rejected)?;
        *staged = Some(Arc::new(next));
        Ok(())
    }

    fn retain_activation<'a>(
        &'a self,
        agent: &RuntimeAgent,
        bootstrap: &[u8],
        next: &RuntimeCapsule,
    ) -> RuntimeResult<Box<dyn DataRefreshHostFence + 'a>> {
        let live = self.live.blocking_write();
        let proposed =
            verify_target_bootstrap_wire(bootstrap, &self.public).map_err(binding_rejected)?;
        proposed.require_serving()?;
        let lineage = proposed
            .data_refresh
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        lineage.verify_historical_base(
            &RuntimeWireVerifier::from_public_key_bytes(&proposed.fleet_runtime_public_key)?,
            next,
        )?;
        let current = agent.with_active_capsule(|capsule, _| Ok(capsule.clone()))?;
        let previous_digest = current.digest()?;
        if previous_digest != next.digest()? {
            openpc_runtime_agent::data_refresh::validate_same_policy_data_refresh(&current, next)?;
        } else if agent.data_refresh_lineage()?.as_ref() != Some(lineage) {
            return Err(RuntimeError::GenerationMismatch);
        }
        let delivered =
            read_target_bootstrap(&self.directory, &self.public).map_err(binding_rejected)?;
        delivered.require_serving()?;
        let mut normalized = delivered.clone();
        normalized.emergency_delivery = None;
        normalized.allocation_delivery = None;
        if normalized != live.manifest {
            return Err(RuntimeError::GenerationMismatch);
        }
        let mut expected = delivered;
        // Upgrade a legacy bootstrap only to the capacity actually enforced here.
        if expected.artifact_capacity_bytes.is_none() && proposed.artifact_capacity_bytes.is_some() {
            expected.artifact_capacity_bytes = Some(agent.artifact_capacity_bytes());
        }
        expected.capsule_id = next.capsule_id.clone();
        expected.capsule_digest = next.digest()?;
        expected.capsule_generation = next.generation;
        expected.data_refresh = Some(lineage.clone());
        if expected != proposed {
            return Err(RuntimeError::GenerationMismatch);
        }
        // The withdrawn session has no serving watcher to journal renewed
        // restrictions. Verify and retain the exact delivery while still fenced.
        if self.routes.is_none() {
            agent.require_credential_refresh_withdrawal()?;
            let now_ns = wall_clock_ns()?;
            if let Some(allocation) = &proposed.allocation_delivery {
                agent.install_allocation_overlay(
                    &allocation.signed_overlay,
                    &allocation.deny_keys,
                    now_ns,
                )?;
            }
            if let Some(emergency) = &proposed.emergency_delivery {
                emergency.install(agent, now_ns)?;
            }
        }
        // The source fence can rely on the signed deny delivery only after
        // this target has journaled it. A prepared refresh must not race it.
        if let Some(emergency) = &proposed.emergency_delivery {
            agent.with_emergency_overlay(|retained| {
                if retained != Some((&emergency.signed_overlay[..], &emergency.deny_keys[..])) {
                    return Err(RuntimeError::GenerationMismatch);
                }
                Ok(())
            })?;
        }
        let next_routes = if let Some(routes) = &self.routes {
            let installed = routes.read().map_err(binding_rejected)?;
            if installed.matches(next) {
                None
            } else {
                Some(
                    self.staged_routes
                        .lock()
                        .map_err(binding_rejected)?
                        .as_ref()
                        .filter(|staged| staged.matches(next))
                        .map(Arc::clone)
                        .ok_or(RuntimeError::GenerationMismatch)?,
                )
            }
        } else {
            None
        };
        crate::runtime_target::stage_target_refresh_bootstrap(
            &self.directory,
            bootstrap,
            &self.public,
        )
        .map_err(binding_rejected)?;
        Ok(Box::new(Fence {
            host: self,
            live,
            next: proposed,
            wire: bootstrap.to_vec(),
            previous_digest,
            next_routes,
        }))
    }
}
impl DataRefreshHostFence for Fence<'_> {
    fn revalidate(&self) -> RuntimeResult<()> {
        let mut delivered = read_target_bootstrap(&self.host.directory, &self.host.public)
            .map_err(binding_rejected)?;
        delivered.require_serving()?;
        if delivered.emergency_delivery != self.next.emergency_delivery {
            return Err(RuntimeError::GenerationMismatch);
        }
        delivered.emergency_delivery = None;
        delivered.allocation_delivery = None;
        if delivered != self.live.manifest {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
    fn activated(
        &mut self,
        agent: &RuntimeAgent,
        bootstrap: &[u8],
        receipt: &[u8],
    ) -> RuntimeResult<()> {
        if bootstrap != self.wire {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let receipt = RuntimeWireVerifier::from_public_key_bytes(&self.host.agent_public)?
            .verify_receipt(receipt)?;
        let active = agent
            .active_canonical_generation()?
            .ok_or(RuntimeError::GenerationMismatch)?;
        if active.0 != self.next.capsule_digest
            || receipt.capsule_digest != active.0
            || receipt.agent_sequence != active.2
            || receipt.status != 1
            || receipt.reason_code != "ACTIVE_LOCAL"
            || agent.data_refresh_lineage()? != self.next.data_refresh
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        write_verified_target_bootstrap(&self.host.directory, &self.wire, &self.host.public)
            .map_err(binding_rejected)?;
        if let Some(routes) = self.next_routes.take() {
            *self
                .host
                .routes
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?
                .write()
                .map_err(binding_rejected)? = routes;
            *self.host.staged_routes.lock().map_err(binding_rejected)? = None;
        }
        let mut normalized = self.next.clone();
        normalized.emergency_delivery = None;
        normalized.allocation_delivery = None;
        self.live.manifest = normalized;
        if self.previous_digest != self.next.capsule_digest && self.live.pending_until.is_none() {
            // Execution handoff budget only. It cannot grant admission or extend
            // signed bounds; compatible refresh preserves only existing admission.
            self.live.pending_until =
                Some(std::time::Instant::now() + std::time::Duration::from_secs(30));
        }
        Ok(())
    }
}

pub(super) async fn watch_current(
    agent: &RuntimeAgent,
    host: &Host,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> RuntimeResult<lifecycle::Exit> {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut previous_failure = None;
    loop {
        tokio::select! {
            biased;
            () = lifecycle::stopped(stop) => { agent.fence_target_disposition()?; return Ok(lifecycle::Exit::Cancelled); },
            _ = interval.tick() => {},
        }
        // Never hold the host pointer fence across a network authority read.
        let outcome = agent.reconcile_target_disposition().await;
        let mut live = host.live.write().await;
        if let Err(exit) =
            lifecycle::reconcile(agent, &live.manifest, async { outcome }, stop).await
        {
            if let lifecycle::Exit::DispositionUnavailable(error) = &exit {
                // A superseded short data head fences RPC use, while the
                // existing native owner must stay available to install its
                // successor. Otherwise refresh and target startup deadlock.
                if refresh_target_restrictions(
                    agent,
                    &live.manifest,
                    &host.directory,
                    &host.public,
                    wall_clock_ns()?,
                )
                .is_err()
                {
                    return Ok(lifecycle::Exit::BootstrapChanged);
                }
                crate::runtime_target_observation::clear(&host.directory)?;
                let overdue = live
                    .pending_until
                    .is_some_and(|deadline| std::time::Instant::now() >= deadline);
                let failure = (error.pc_code(), overdue);
                if previous_failure != Some(failure) {
                    eprintln!(
                        "{}",
                        serde_json::json!({"event":"runtime_data_sources_fenced", "targetId":live.manifest.target_runtime_id,
                        "code":error.pc_code(), "installationOverdue":overdue})
                    );
                    previous_failure = Some(failure);
                }
                continue;
            }
            return Ok(exit);
        }
        previous_failure = None;
        live.pending_until = None;
        if refresh_target_restrictions(
            agent,
            &live.manifest,
            &host.directory,
            &host.public,
            wall_clock_ns()?,
        )
        .is_err()
        {
            return Ok(lifecycle::Exit::BootstrapChanged);
        }
        crate::runtime_target_observation::publish(
            &host.directory,
            agent,
            &live.manifest.protected_class_set_digest,
            wall_clock_ns()?,
        )?;
    }
}

/// Keep only native data installation available during an authenticated renewal
/// withdrawal. Protected listeners reopen through the ordinary lifecycle only
/// after genuine Restore/ACK; no serving permission is inferred from fresh data.
pub(super) async fn run_withdrawn(
    config: &TargetConfig,
    manifest: &TargetBootstrapManifest,
    public: &[u8],
    agent: Arc<RuntimeAgent>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> TargetResult<lifecycle::Exit> {
    agent
        .require_credential_refresh_withdrawal()
        .map_err(|error| error.to_string())?;
    agent
        .fence_target_disposition()
        .map_err(|error| error.to_string())?;
    crate::runtime_target_observation::clear(&config.bootstrap_directory)
        .map_err(|error| error.to_string())?;
    let parent = config
        .pds_socket
        .parent()
        .ok_or("target socket parent rejected")?;
    let policy = socket_policy(parent, config.envoy_uid, "target socket directory rejected")?;
    let mut session = Session::start(config, manifest, public, agent.clone(), policy, None).await?;
    let result = async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = lifecycle::stopped(stop) => return Ok(lifecycle::Exit::Cancelled),
                failed = session.failed() => { failed.map_err(|error| error.to_string())?; return Err("withdrawn data owner stopped".into()); },
                _ = interval.tick() => {},
            }
            // A renewed credential changes the signed bootstrap, not serving authority.
            // Release this session so the existing lifecycle authenticates the new peer.
            let current = match read_target_bootstrap(&config.bootstrap_directory, public) {
                Ok(current) => current,
                Err(_) => return Ok(lifecycle::Exit::BootstrapUnavailable),
            };
            if current.target_disposition.as_ref().map(|binding| &binding.target)
                != manifest.target_disposition.as_ref().map(|binding| &binding.target)
            {
                return Ok(lifecycle::Exit::BootstrapChanged);
            }
            match agent.reconcile_target_disposition().await {
                Ok(openpc_runtime_agent::target_disposition::DispositionReconciliation::Verified(
                    TargetDispositionAction::Restore | TargetDispositionAction::ConfirmActivation)) => {
                    return Ok(lifecycle::Exit::BootstrapChanged);
                },
                _ => {
                    agent.fence_target_disposition().map_err(|error| error.to_string())?;
                    if agent.require_credential_refresh_withdrawal().is_err() {
                        return Ok(lifecycle::Exit::BootstrapChanged);
                    }
                },
            }
        }
    }.await;
    session.shutdown().await?;
    result
}
