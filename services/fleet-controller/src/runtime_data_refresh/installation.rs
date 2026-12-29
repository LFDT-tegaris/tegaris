//! Host-installed inputs for the PTV refresh producer and current-source reader.
//! Preparation releases its read transactions; callers retain source fences only
//! after acquiring their normal Control roots, preserving Control -> Fact order.
use super::*;
use crate::runtime_target::{
    GovernedJournalAdmission, GovernedOwnerTrust, TargetBootstrapManifest, read_target_bootstrap,
};
use base64ct::{Base64, Encoding};
use openpc_fact_service::{
    FactSignatureVerifier, PolicyFactReader, ptv_publication::PtvIndexPublication,
};
use openpc_runtime_agent::{
    CapsuleTrust,
    authority_artifact::AuthoritySourceBinding,
    data_refresh::{DataRefreshClient, DataRefreshLimits},
};
use std::{os::unix::fs::MetadataExt, path::PathBuf};
use uuid::Uuid;

#[derive(Clone)]
pub struct DataRefreshInstallation {
    runtime_root: PathBuf,
    socket_path: PathBuf,
    bootstrap_public: Vec<u8>,
    authority_signer: String,
    facts: PolicyFactReader,
    fact_verifier: FactSignatureVerifier,
}
/// Authenticated historical custody; this value carries no current Fact lease.
pub struct NativeDataSources {
    pub native: VerifiedDataSnapshot,
    pub manifest: TargetBootstrapManifest,
    pub bootstrap_recovery: bool,
}
pub struct PreparedDataSources {
    pub native: VerifiedDataSnapshot,
    pub manifest: TargetBootstrapManifest,
    pub publication: Option<PtvIndexPublication>,
    pub scoped_writes: bool,
}
impl DataRefreshInstallation {
    pub fn new(
        runtime_root: PathBuf,
        socket_path: PathBuf,
        bootstrap_public: Vec<u8>,
        authority_signer: String,
        facts: PolicyFactReader,
        fact_verifier: FactSignatureVerifier,
    ) -> RuntimeResult<Self> {
        if !runtime_root.is_absolute()
            || !socket_path.is_absolute()
            || authority_signer.is_empty()
            || bootstrap_public.is_empty()
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            runtime_root,
            socket_path,
            bootstrap_public,
            authority_signer,
            facts,
            fact_verifier,
        })
    }
    pub fn client(&self) -> RuntimeResult<DataRefreshClient> {
        // Trust the installed private socket directory's owner, never the socket
        // file or a request-supplied UID. The native listener uses this same owner.
        let parent = self
            .socket_path
            .parent()
            .ok_or(RuntimeError::InvalidInput)?;
        let metadata =
            std::fs::symlink_metadata(parent).map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if !metadata.is_dir() || metadata.mode() & 0o022 != 0 {
            return Err(RuntimeError::TargetIdentity);
        }
        DataRefreshClient::new(
            self.socket_path.clone(),
            metadata.uid(),
            metadata.gid(),
            DataRefreshLimits {
                maximum_message_bytes: 16 * 1024 * 1024,
                timeout_ms: 10_000,
            },
        )
    }
    pub fn fact_trust(&self) -> crate::target_disposition::TargetFactTrust<'_> {
        crate::target_disposition::TargetFactTrust {
            fact_verifier: &self.fact_verifier,
            installed_authority_signer_id: &self.authority_signer,
        }
    }
    pub fn facts(&self) -> &PolicyFactReader {
        &self.facts
    }

    /// Probe only the authenticated native socket. Old readers reject this
    /// request, so Fleet cannot rely on their ignoring an unknown deny scope.
    pub fn supports_scoped_reads(&self, native: &VerifiedDataSnapshot) -> RuntimeResult<bool> {
        let current = self.client()?.current_with_read_restrictions()?;
        let receipt = Base64::decode_vec(&current.activation_receipt_base64)
            .map_err(|_| RuntimeError::InvalidInput)?;
        Ok(&current.capsule == native.capsule() && receipt == native.activation_receipt())
    }

    pub fn supports_scoped_writes(&self, native: &VerifiedDataSnapshot) -> RuntimeResult<bool> {
        let current = self.client()?.current_with_write_grant_restrictions()?;
        let receipt = Base64::decode_vec(&current.activation_receipt_base64)
            .map_err(|_| RuntimeError::InvalidInput)?;
        Ok(&current.capsule == native.capsule() && receipt == native.activation_receipt())
    }

    pub fn read_native(
        &self,
        participant: Uuid,
        privacy: Uuid,
        target: Uuid,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
    ) -> Result<Option<NativeDataSources>, String> {
        self.read_native_inner(participant, privacy, target, fleet, agent, false)
    }

    pub fn read_native_for_settlement(
        &self,
        participant: Uuid,
        privacy: Uuid,
        target: Uuid,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
    ) -> Result<Option<NativeDataSources>, String> {
        self.read_native_inner(participant, privacy, target, fleet, agent, true)
    }

    fn read_native_inner(
        &self,
        participant: Uuid,
        privacy: Uuid,
        target: Uuid,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
        allow_transition: bool,
    ) -> Result<Option<NativeDataSources>, String> {
        if [participant, privacy, target]
            .iter()
            .any(|id| id.get_version_num() != 7)
        {
            return Err("data refresh source scope rejected".into());
        }
        let mut manifest = read_target_bootstrap(
            &self
                .runtime_root
                .join("target-bootstrap")
                .join(target.to_string()),
            &self.bootstrap_public,
        )?;
        manifest
            .require_serving()
            .map_err(|_| "data refresh bootstrap suspended")?;
        if manifest.participant_id != participant.to_string()
            || manifest.privacy_domain_id != privacy.to_string()
            || manifest.target_runtime_id != target.to_string()
            || manifest.authority_signer_id != self.authority_signer
        {
            return Err("data refresh installed scope rejected".into());
        }
        if manifest.source_only {
            return Ok(None);
        }
        let admission = GovernedJournalAdmission::new(&GovernedOwnerTrust {
            participant_id: &manifest.participant_id,
            privacy_domain_id: &manifest.privacy_domain_id,
            target_runtime_id: &manifest.target_runtime_id,
            authority_signer_id: &manifest.authority_signer_id,
            authority_public_key: &manifest.fleet_runtime_public_key,
            identity_runtime_public_key: &manifest.identity_runtime_public_key,
            identity_profile_digest: manifest.identity_profile_digest.clone(),
            fact_verify_key: &manifest.fact_verify_key,
            fact_verify_key_id: &manifest.fact_verify_key_id,
            mrpc_runtime_profile: &manifest.mrpc_runtime_profile,
        });
        let trust = CapsuleTrust {
            target_id: manifest.target_runtime_id.clone(),
            fleet_id: manifest.fleet_id.clone(),
            fleet_signer_id: manifest.fleet_signer_id.clone(),
            agent_signer_id: manifest.agent_signer_id.clone(),
            contract_set_manifest_digest: manifest.contract_set_manifest_digest.clone(),
            schema_registry_digest: manifest.schema_registry_digest.clone(),
            cose_purpose_registry_digest: manifest.cose_purpose_registry_digest.clone(),
            complete_component_set_digest: manifest.complete_component_set_digest.clone(),
        };
        let installed_manifest = manifest.clone();
        let observed =
            openpc_runtime_agent::RuntimeAgent::read_canonical_data_snapshot_during_refresh(
                &trust,
                &manifest.fleet_runtime_public_key,
                &agent.public_key_bytes(),
                &self.runtime_root.join("agent").join(target.to_string()),
                &manifest.capsule_digest,
                &admission,
            )
            .map_err(|_| "data refresh committed native custody unavailable")?;
        let mut bootstrap_recovery = false;
        let raw = match observed {
            openpc_runtime_agent::data_refresh::DataSnapshotRead::Current(raw) => raw,
            openpc_runtime_agent::data_refresh::DataSnapshotRead::CompatibleTransition(raw) => {
                if !allow_transition {
                    return Err(crate::target_disposition::TARGET_DISPOSITION_BUSY.into());
                }
                bootstrap_recovery = true;
                manifest.capsule_id = raw.capsule.capsule_id.clone();
                manifest.capsule_generation = raw.capsule.generation;
                manifest.capsule_digest = raw
                    .capsule
                    .digest()
                    .map_err(|_| "recovery capsule rejected")?;
                manifest.data_refresh = raw.lineage.clone();
                raw
            }
        };
        let token_bytes = Base64::decode_vec(&raw.activation_token_base64)
            .map_err(|_| "data refresh token encoding rejected")?;
        let token = fleet
            .verify_activation_token(&token_bytes)
            .map_err(|_| "data refresh native token rejected")?;
        let native = VerifiedDataSnapshot::verify(
            raw,
            &trust,
            fleet,
            agent,
            &manifest.capsule_digest,
            &token.xds_version_digest,
            &admission,
        )
        .map_err(|_| "data refresh native custody rejected")?;
        if native.lineage() != manifest.data_refresh.as_ref() {
            return Err("data refresh bootstrap ancestry changed".into());
        }
        let reread = read_target_bootstrap(
            &self
                .runtime_root
                .join("target-bootstrap")
                .join(target.to_string()),
            &self.bootstrap_public,
        )?;
        if reread != installed_manifest {
            return Err(crate::target_disposition::TARGET_DISPOSITION_BUSY.into());
        }
        Ok(Some(NativeDataSources {
            native,
            manifest,
            bootstrap_recovery,
        }))
    }

    pub async fn prepare(
        &self,
        participant: Uuid,
        privacy: Uuid,
        target: Uuid,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
    ) -> Result<Option<PreparedDataSources>, String> {
        self.prepare_publication(participant, privacy, target, fleet, agent, false)
            .await
    }

    /// Current serving reads the exact installed generation. Refresh production
    /// continues to select the latest publication through `prepare`.
    pub async fn prepare_installed(
        &self,
        participant: Uuid,
        privacy: Uuid,
        target: Uuid,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
    ) -> Result<Option<PreparedDataSources>, String> {
        self.prepare_publication(participant, privacy, target, fleet, agent, true)
            .await
    }

    async fn prepare_publication(
        &self,
        participant: Uuid,
        privacy: Uuid,
        target: Uuid,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
        installed: bool,
    ) -> Result<Option<PreparedDataSources>, String> {
        let Some(native) = self.read_native(participant, privacy, target, fleet, agent)? else {
            return Ok(None);
        };
        self.prepare_from_native(native, fleet, installed)
            .await
            .map(Some)
    }

    pub async fn prepare_from_native(
        &self,
        data: NativeDataSources,
        fleet: &RuntimeWireVerifier,
        installed: bool,
    ) -> Result<PreparedDataSources, String> {
        let NativeDataSources {
            native, manifest, ..
        } = data;
        let participant =
            Uuid::parse_str(&manifest.participant_id).map_err(|_| "invalid data participant")?;
        let privacy = Uuid::parse_str(&manifest.privacy_domain_id)
            .map_err(|_| "invalid data privacy domain")?;
        let target =
            Uuid::parse_str(&manifest.target_runtime_id).map_err(|_| "invalid data target")?;
        if installed {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "installed data clock unavailable")?
                .as_nanos();
            if now < u128::from(native.capsule().not_before_ns) {
                return Err("installed data not yet valid".into());
            }
            if now >= u128::from(native.capsule().hard_expiry_ns) {
                return Err(super::CURRENT_DATA_EXPIRED.into());
            }
        }
        let carries_write_restrictions = manifest.emergency_delivery.as_ref().is_some_and(|delivery| {
            fleet.verify_emergency_overlay_keys(&delivery.signed_overlay, &delivery.deny_keys)
                .is_ok_and(|(_, keys)| keys.iter().any(|key| {
                    key.starts_with(pc_policy_core::cigl::grants::WRITE_RESTRICTION_SCOPE_PREFIX)
                }))
        });
        let scoped_writes = carries_write_restrictions && tokio::task::block_in_place(|| {
            self.supports_scoped_writes(&native).unwrap_or(false)
        });
        let configuration_binding = AuthoritySourceBinding {
            artifact_id: "openpc.invocation.configuration".into(),
            artifact_class: 1,
            source_media_type: "application/cbor".into(),
            definition_digest: Digest::of(b"openpc.invocation.configuration-source.v1"),
            signer_id: self.authority_signer.clone(),
            maximum_source_bytes: 4 * 1024 * 1024,
        };
        let (_, _, bytes) = configuration_binding
            .in_capsule(fleet, native.capsule(), native.artifacts())
            .map_err(|_| "data refresh invocation source rejected")?;
        let configuration = pc_policy_core::invocation::decode_active_invocation_configuration(
            bytes,
            &Digest::of(bytes),
        )
        .map_err(|_| "data refresh invocation configuration rejected")?;
        let selected = configuration
            .assets
            .iter()
            .filter(|asset| asset.ptv_recipient_policy.is_some())
            .collect::<Vec<_>>();
        let has_ptv = native
            .capsule()
            .artifact_components
            .iter()
            .any(|component| {
                component.component_id
                    == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
            });
        if selected.is_empty() {
            if has_ptv {
                return Err("required PTV configuration missing".into());
            }
            return Ok(PreparedDataSources {
                native,
                manifest,
                publication: None,
                scoped_writes,
            });
        }
        if !has_ptv {
            return Err("required PTV custody missing".into());
        }
        let first = selected
            .first()
            .ok_or("data refresh PTV method unavailable")?;
        if selected.iter().any(|asset| {
            asset.tenant_id != participant.to_string()
                || asset.privacy_domain_id != privacy.to_string()
                || asset.chain_id != first.chain_id
                || asset.genesis_digest != first.genesis_digest
        }) {
            return Err("data refresh target chain ambiguous".into());
        }
        let scope = openpc_fact_service::facts::ptv_index::PtvIndexScope {
            participant_id: participant.to_string(),
            privacy_domain_id: privacy.to_string(),
            runtime_target_id: target.to_string(),
            chain_id: first
                .chain_id
                .parse()
                .map_err(|_| "data refresh chain rejected")?,
            genesis_hash: format!("0x{}", first.genesis_digest.as_str()),
        };
        // Only the exact previously installed, signed publication can be carried
        // through a refresh when the Fact owner has no current replacement.
        let installed_publication = || -> Result<PtvIndexPublication, String> {
            let component = native
                .capsule()
                .artifact_components
                .iter()
                .find(|c| {
                    c.component_id == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
                })
                .ok_or("installed PTV component missing")?;
            let bytes = native
                .artifacts()
                .get(&component.content_digest)
                .ok_or("installed PTV bytes missing")?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "installed publication clock unavailable")?
                .as_millis();
            let history = self
                .fact_verifier
                .verify_ptv_publication_history(bytes, &scope, native.artifacts())
                .map_err(|_| "installed PTV publication rejected")?;
            if now < u128::from(history.index().expires_at_ms())
                && !history.index().is_current(now as u64)
            {
                return Err("installed PTV publication not yet valid".into());
            }
            Ok(history)
        };
        let publication = if installed {
            installed_publication()?
        } else {
            match self.facts.ptv_publication(&scope, 5000).await {
                Ok(Some(fresh)) => fresh,
                _ => {
                    let prior = installed_publication()?;
                    if !super::expired_index(&prior)? {
                        return Err("current PTV publication unavailable".into());
                    }
                    prior
                }
            }
        };
        if !installed && !super::expired_index(&publication)? {
            for asset in &selected {
                let approved = asset.ptv_fact_admission_profile.as_ref().ok_or("PTV profile missing")?;
                let current = pc_policy_core::ptv::PtvFactAdmissionProfile::resolve(&configuration,&approved.profile_id)
                    .map_err(|_| "PTV profile unavailable")?;
                if !approved.permits_renewal(&current) || !publication.index().matches_profile(&current) {
                    return Err("PTV coverage profile mismatch".into());
                }
            }
        }
        Ok(PreparedDataSources {
            native,
            manifest,
            publication: Some(publication),
            scoped_writes,
        })
    }
}
