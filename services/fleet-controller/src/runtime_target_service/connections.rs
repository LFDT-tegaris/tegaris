//! Install the complete signed connection set before acquiring registry leases.
//! Leases pin the registry, so interleaving installation and acquisition deadlocks.
use super::*;
use openpc_multi_rpc::explorer_source::ExplorerProviderCapabilities;
use openpc_runtime_agent::privacy_explorer::reader_owner::ExplorerProvider;
use std::collections::BTreeSet;

#[derive(Clone)]
pub(super) struct RequestProvider {
    pub connection: Arc<openpc_multi_rpc::provider_connection::HttpConnectionSnapshot>,
    pub plan: HashPinnedCallProbePlan,
    pub read_block_authority: openpc_multi_rpc::read_block_authority::ReadBlockAuthority,
    pub profile: pc_provider_api::ProviderProfileV1,
}

#[derive(Clone)]
pub(super) struct EventProvider {
    pub registry: Arc<ConnectionRegistry>,
    pub record: ConnectionRecord,
    pub profile: pc_provider_api::ProviderProfileV1,
    pub plan: openpc_multi_rpc::provider_connection::websocket_probe::WssProbePlan,
}

pub(super) async fn install(
    target_id: &str,
    provider_directory: &Path,
    manifest: &TargetBootstrapManifest,
    routing: &RoutingSnapshotSource,
    certification: &ProviderCertificationSource,
    registry_directory: &Path,
) -> TargetResult<(Vec<RequestProvider>, Vec<RecoveryRoute>, Vec<EventProvider>)> {
    // Multiple RPC methods share one registry lease. Count the same keys as
    // the installation loop, before changing any connection journals.
    let connections = routing
        .assignments
        .iter()
        .map(|route| (&route.provider_profile_id, &route.endpoint_id))
        .collect::<std::collections::BTreeSet<_>>();
    if connections.is_empty() || connections.len() > 16 {
        return Err("target route connection capacity rejected".into());
    }
    let mut installed = std::collections::BTreeMap::new();
    let mut event_providers = Vec::new();
    let mut event_installed = std::collections::BTreeSet::new();
    for assignment in &routing.assignments {
        let key = (
            assignment.provider_profile_id.clone(),
            assignment.endpoint_id.clone(),
        );
        if installed.contains_key(&key) || event_installed.contains(&key) {
            continue;
        }
        let mut providers = certification.certifications.iter().filter(|candidate| {
            candidate.provider_profile_id == assignment.provider_profile_id
                && candidate.endpoint_id == assignment.endpoint_id
        });
        let provider = providers
            .next()
            .ok_or("target provider certification unavailable")?;
        if providers.next().is_some() {
            return Err("target provider certification ambiguous".into());
        }
        let profile = openpc_multi_rpc::qualify_provider_profile(
            &provider.provider_profile_cbor,
            &format!("sha256:{}", provider.provider_artifact_digest.as_str()),
        )
        .map_err(|_| "target provider profile rejected")?;
        // A physical endpoint can have independently qualified read/write
        // profiles. Keep connection journals and leases scoped to their owner.
        let directory =
            registry_directory.join(Digest::of(&assignment.provider_profile_id).as_str());
        secure_directory(&directory, "target provider directory unavailable")?;
        let registry = ConnectionRegistry::open(&directory, target_id, 8)
            .map_err(|_| "target provider registry rejected")?;
        if profile.idempotency == pc_provider_api::IdempotencyClass::StatefulSession {
            let prior = match registry.readback(&provider.endpoint_id).await {
                Ok(record) => Some(record),
                Err(openpc_multi_rpc::provider_connection::ConnectionError::NotInstalled) => None,
                Err(_) => return Err("event connection journal unavailable".into()),
            };
            let prepared = provider_probe_source::prepare_matching_websocket(
                provider_directory,
                &profile,
                &manifest.participant_id,
                &manifest.privacy_domain_id,
                prior
                    .as_ref()
                    .map_or(1, |record| record.resolution_generation.saturating_add(1)),
            )?;
            if prepared.endpoint_id != provider.endpoint_id {
                return Err("event endpoint binding rejected".into());
            }
            let record = registry
                .install_websocket(
                    &provider.provider_profile_id,
                    prior
                        .as_ref()
                        .map_or(0, |record| record.dispatcher_generation),
                    prepared.connection,
                )
                .await
                .map_err(|_| "event connection installation rejected")?;
            if record.configuration_digest != provider.connection_configuration_digest {
                return Err("event connection commitment rejected".into());
            }
            event_installed.insert(key);
            event_providers.push(EventProvider {
                registry: Arc::new(registry),
                record,
                profile,
                plan: prepared.plan,
            });
            continue;
        }
        let (record, plan, authority) = install_connection(
            provider_directory,
            &registry,
            provider,
            &profile,
            &manifest.participant_id,
            &manifest.privacy_domain_id,
        )
        .await?;
        installed.insert(key, (registry, record, plan, authority, profile));
    }
    let mut leased = std::collections::BTreeMap::new();
    for ((owner, endpoint), (registry, record, plan, authority, profile)) in installed {
        let connection = Arc::new(
            registry
                .http_snapshot(&owner, &endpoint, &record.configuration_digest)
                .map_err(|_| "target provider lease rejected")?,
        );
        leased.insert((owner, endpoint), (connection, plan, authority, profile));
    }
    let mut request_providers = Vec::new();
    let mut recovery_routes = Vec::new();
    let mut selected = std::collections::BTreeSet::new();
    for assignment in &routing.assignments {
        if event_installed.contains(&(
            assignment.provider_profile_id.clone(),
            assignment.endpoint_id.clone(),
        )) {
            continue;
        }
        let (connection, plan, authority, profile) = leased
            .get(&(
                assignment.provider_profile_id.clone(),
                assignment.endpoint_id.clone(),
            ))
            .ok_or("target installed provider missing")?;
        if assignment.purpose == 4 {
            recovery_routes.push(RecoveryRoute {
                assignment: assignment.clone(),
                connection: connection.clone(),
                plan: plan.clone(),
            });
        } else if selected.insert((
            assignment.provider_profile_id.clone(),
            assignment.endpoint_id.clone(),
        )) {
            request_providers.push(RequestProvider {
                connection: connection.clone(),
                plan: plan.clone(),
                read_block_authority: authority.clone(),
                profile: profile.clone(),
            });
        }
    }
    if request_providers.is_empty() {
        return Err("target request routing assignment missing".into());
    }
    Ok((request_providers, recovery_routes, event_providers))
}

pub(super) struct Routes {
    pub slot: usize,
    pub routing_digest: Digest,
    pub certification_digest: Digest,
    pub validity: BTreeSet<u64>,
    pub requests: Vec<RequestProvider>,
    pub recovery: Vec<RecoveryRoute>,
    pub events: Vec<EventProvider>,
}
impl Routes {
    pub fn matches(&self, capsule: &RuntimeCapsule) -> bool {
        self.routing_digest == capsule.routing_snapshot_digest
            && self.certification_digest == capsule.provider_certification_registry_digest
    }

    pub(super) fn explorer_provider(
        &self,
        capsule: &RuntimeCapsule,
        target: &crate::runtime_explorer::ApprovedExplorerTarget,
    ) -> RuntimeResult<ExplorerProvider> {
        if !self.matches(capsule) {
            return Err(RuntimeError::GenerationMismatch);
        }
        let mut matching = self.requests.iter().filter(|provider| {
            provider.profile.idempotency == pc_provider_api::IdempotencyClass::IdempotentRead
                && provider.plan.chain_id == target.registration.chain_id.get()
                && provider.plan.genesis_hash == target.registration.genesis_digest
                && provider.profile.network_id == target.network_id
                && provider
                    .connection
                    .record()
                    .is_ok_and(|record| record.provider_id == target.provider_id)
        });
        let selected = matching.next().ok_or(RuntimeError::RuntimeUnavailable)?;
        if matching.next().is_some() {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(ExplorerProvider {
            connection: selected.connection.clone(),
            capabilities: ExplorerProviderCapabilities::from_qualified(
                &selected.profile,
                &selected.plan,
            ),
        })
    }

    pub async fn prepare(
        target_id: &str,
        provider_directory: &Path,
        runtime_root: &Path,
        manifest: &TargetBootstrapManifest,
        capsule: &RuntimeCapsule,
        routing: &RoutingSnapshotSource,
        certification: &ProviderCertificationSource,
        slot: usize,
    ) -> TargetResult<Self> {
        let directory = runtime_root.join("connections").join(target_id);
        secure_directory(&directory, "target connection directory unavailable")?;
        let directory = if slot == 0 {
            directory
        } else {
            directory.join("alternate")
        };
        secure_directory(&directory, "target connection slot unavailable")?;
        let (requests, recovery, events) = install(
            target_id,
            provider_directory,
            manifest,
            routing,
            certification,
            &directory,
        )
        .await?;
        Ok(Self {
            slot,
            routing_digest: capsule.routing_snapshot_digest.clone(),
            certification_digest: capsule.provider_certification_registry_digest.clone(),
            validity: routing
                .assignments
                .iter()
                .map(|route| route.valid_until_ns)
                .collect(),
            requests,
            recovery,
            events,
        })
    }
}

pub(super) fn decode_routes(
    capsule: &RuntimeCapsule,
    artifacts: &std::collections::BTreeMap<Digest, Vec<u8>>,
    manifest: &TargetBootstrapManifest,
) -> RuntimeResult<(RoutingSnapshotSource, ProviderCertificationSource)> {
    use crate::routing_publication::{
        CERTIFICATION_ARTIFACT_ID, CERTIFICATION_DEFINITION, ROUTING_ARTIFACT_ID,
        ROUTING_DEFINITION,
    };
    let verifier = openpc_runtime_agent::RuntimeWireVerifier::from_public_key_bytes(
        &manifest.fleet_runtime_public_key,
    )?;
    let read = |artifact_id: &str, definition: &[u8]| {
        let owner = openpc_runtime_agent::authority_artifact::AuthoritySourceBinding {
            artifact_id: artifact_id.into(),
            artifact_class: 1,
            source_media_type: "application/cbor".into(),
            definition_digest: Digest::of(definition),
            signer_id: manifest.authority_signer_id.clone(),
            maximum_source_bytes: 4 * 1024 * 1024,
        };
        owner
            .in_capsule(&verifier, capsule, artifacts)
            .map(|(_, _, bytes)| bytes)
    };
    Ok((
        decode_source(read(ROUTING_ARTIFACT_ID, ROUTING_DEFINITION)?)
            .map_err(|_| RuntimeError::InvalidInput)?,
        decode_source(read(CERTIFICATION_ARTIFACT_ID, CERTIFICATION_DEFINITION)?)
            .map_err(|_| RuntimeError::InvalidInput)?,
    ))
}
