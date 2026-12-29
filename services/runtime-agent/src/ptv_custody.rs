//! A typed Fact sidecar uses the existing capsule's exact component closure.
//! Policies and ordinary fact components keep their own semantic identities.
use crate::{ActiveCapsuleLease, ArtifactAdmission, ArtifactComponent, RuntimeCapsule};
use openpc_fact_service::{
    FactSignatureVerifier, VerifiedPtvIndex,
    ptv_publication::{PTV_INDEX_COMPONENT_ID, PTV_INDEX_COMPONENT_TYPE, PtvIndexPublication},
};
use pc_runtime_types::{
    Digest, RuntimeError, RuntimeResult, ptv_fact_schema::PTV_TRANSACTION_INDEX_SCHEMA_ID,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
pub struct PtvArtifactAdmission {
    participant: String,
    privacy: String,
    target: String,
    verifier: FactSignatureVerifier,
    remaining: Arc<dyn ArtifactAdmission>,
    installed: std::sync::Mutex<Option<InstalledPtvState>>,
}
#[derive(Clone)]
pub struct InstalledPtvState {
    capsule_digest: Digest,
    publication: Arc<PtvIndexPublication>,
}
impl InstalledPtvState {
    pub fn index<'a>(
        &'a self,
        active: &ActiveCapsuleLease<'_>,
    ) -> RuntimeResult<&'a VerifiedPtvIndex> {
        if active.capsule().digest()? != self.capsule_digest {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(self.publication.index())
    }
}
impl PtvArtifactAdmission {
    pub fn new(
        participant: String,
        privacy: String,
        target: String,
        verifier: FactSignatureVerifier,
        remaining: Arc<dyn ArtifactAdmission>,
    ) -> Self {
        Self {
            participant,
            privacy,
            target,
            verifier,
            remaining,
            installed: std::sync::Mutex::new(None),
        }
    }
    /// Only an active, already admitted capsule can reuse this immutable
    /// projection. Installation still checks every supplied artifact. No
    /// permission, viewer membership decision or freshness is cached.
    pub(crate) fn installed_state(
        &self,
        active: &ActiveCapsuleLease<'_>,
        now_ns: u64,
    ) -> RuntimeResult<Option<InstalledPtvState>> {
        let key = active.capsule().digest()?;
        let hit = self
            .installed
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .as_ref()
            .filter(|state| state.capsule_digest == key)
            .cloned();
        if let Some(state) = hit {
            let index = state.index(active)?;
            if now_ns / 1_000_000 < index.expires_at_ms() && !index.is_current(now_ns / 1_000_000) {
                return Err(RuntimeError::ExpiredAuthorization);
            }
            return Ok(Some(state));
        }
        let state = self
            .admit_ptv_state(active.capsule(), active.artifacts()?, now_ns)?
            .map(|(s, _)| s);
        *self
            .installed
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)? = state.clone();
        Ok(state)
    }
    pub fn admit_ptv_state(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
        now_ns: u64,
    ) -> RuntimeResult<Option<(InstalledPtvState, BTreeSet<Digest>)>> {
        // Always verify custody. Only private operations require a live index.
        let admitted = self.admit_artifact(capsule, artifacts)?;
        let now = now_ns / 1_000_000;
        if admitted.as_ref().is_some_and(|(state, _)| {
            let index = state.publication.index();
            now < index.expires_at_ms() && !index.is_current(now)
        }) {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(admitted)
    }
    fn admit_artifact(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<Option<(InstalledPtvState, BTreeSet<Digest>)>> {
        let matches = capsule
            .artifact_components
            .iter()
            .filter(|component| component.component_id == PTV_INDEX_COMPONENT_ID)
            .collect::<Vec<_>>();
        if matches.is_empty() {
            return Ok(None);
        }
        if matches.len() != 1 || capsule.target_runtime_id != self.target {
            return Err(RuntimeError::TargetIdentity);
        }
        let component = matches[0];
        let bytes = artifacts
            .get(&component.content_digest)
            .ok_or(RuntimeError::InvalidDigest)?;
        if (component.schema_id != u64::from(PTV_TRANSACTION_INDEX_SCHEMA_ID)
            && component.schema_id
                != u64::from(pc_runtime_types::ptv_fact_schema::PTV_COVERED_INDEX_SCHEMA_ID))
            || component.schema_version != 1
            || component.component_type != PTV_INDEX_COMPONENT_TYPE
            || !component.required
            || component.size_bytes != bytes.len() as u64
            || Digest::of(bytes) != component.content_digest
        {
            return Err(RuntimeError::InvalidDigest);
        }
        // Untrusted claims select the Fact owner's chain tuple, never policy
        // authority. Its signature and all original shard contents are checked
        // below; RPC evaluation still requires the exact current resource chain.
        let value = pc_policy_core::runtime_wire::decode(bytes, 1_049_600)?;
        let payload = value
            .as_array()
            .and_then(|fields| fields.get(2))
            .and_then(ciborium::Value::as_bytes)
            .ok_or(RuntimeError::InvalidInput)?;
        let claims = openpc_fact_service::facts::ptv_index::PtvTransactionIndex::from_cbor(payload)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        let scope = openpc_fact_service::facts::ptv_index::PtvIndexScope {
            participant_id: self.participant.clone(),
            privacy_domain_id: self.privacy.clone(),
            runtime_target_id: self.target.clone(),
            chain_id: claims.scope.chain_id,
            genesis_hash: claims.scope.genesis_hash,
        };
        let publication = self
            .verifier
            .verify_ptv_publication_history(bytes, &scope, artifacts)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        if component.schema_id != u64::from(publication.index().schema_id())
            || publication.index().semantic_digest() != &component.semantic_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let closure = publication.closure().clone();
        Ok(Some((
            InstalledPtvState {
                capsule_digest: capsule.digest()?,
                publication: Arc::new(publication),
            },
            closure,
        )))
    }
}
impl ArtifactAdmission for PtvArtifactAdmission {
    fn validate(&self, component: &ArtifactComponent, bytes: &[u8]) -> RuntimeResult<()> {
        if component.component_id == PTV_INDEX_COMPONENT_ID {
            return Err(RuntimeError::InvalidInput);
        }
        self.remaining.validate(component, bytes)
    }
    fn validate_component_in_bundle(
        &self,
        capsule: &RuntimeCapsule,
        component: &ArtifactComponent,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        if component.component_id == PTV_INDEX_COMPONENT_ID {
            self.admit_artifact(capsule, artifacts)?
                .map(|(_, closure)| closure)
                .ok_or(RuntimeError::InvalidAuthorization)
        } else {
            self.remaining
                .validate_component_in_bundle(capsule, component, artifacts)
        }
    }
}
