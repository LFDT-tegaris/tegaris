//! Narrow same-policy source refresh. The ordinary native capsule preparation,
//! ADS acknowledgement and one-use activation owners remain mandatory.
use crate::{ArtifactComponent, RuntimeAgent, RuntimeCapsule};
use openpc_fact_service::ptv_publication::{PTV_INDEX_COMPONENT_ID, PTV_INDEX_COMPONENT_TYPE};
use pc_policy_core::{
    identity_profiles::{
        HUMAN_PROFILE_COMPONENT_ID, IDENTITY_SNAPSHOT_COMPONENT_ID, WORKLOAD_PROFILE_COMPONENT_ID,
    },
    runtime_wire::Profile,
};
use pc_runtime_types::{
    Digest, RuntimeError, RuntimeResult, ptv_fact_schema::PTV_TRANSACTION_INDEX_SCHEMA_ID,
};
use std::collections::BTreeMap;
mod assembly;
mod client;
pub use assembly::{DataRefreshCandidate, assemble_data_refresh};
mod effect;
mod lineage;
pub use effect::{VerifiedDataRefreshEffect, verify_native_activation};
mod protocol;
mod server;
pub use client::DataRefreshClient;
pub use lineage::DataRefreshLineage;
pub(crate) use lineage::{disposition_base, validate_journal_lineage};
pub use protocol::{ActiveDataSnapshot, DataRefreshLimits};
pub use server::{DataRefreshHost, DataRefreshHostFence, serve_data_refresh};

/// Passive custody observation only; neither variant grants serving authority.
pub enum DataSnapshotRead {
    Current(ActiveDataSnapshot),
    CompatibleTransition(ActiveDataSnapshot),
}

/// Permits changed authoritative data only. It cannot install a different
/// policy, route, provider, ABI, resource scope, registry or emergency overlay.
pub fn validate_same_policy_data_refresh(
    previous: &RuntimeCapsule,
    next: &RuntimeCapsule,
) -> RuntimeResult<()> {
    if next.lifecycle_mode != 2
        || next.previous_capsule_digest.as_ref() != Some(&previous.digest()?)
        || previous.generation.checked_add(1) != Some(next.generation)
        || next.capsule_id == previous.capsule_id
        || next.issued_at_ns < previous.issued_at_ns
        || next.not_before_ns < next.issued_at_ns
        || next.not_before_ns >= next.hard_expiry_ns
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let immutable = |capsule: &RuntimeCapsule| {
        capsule
            .artifact_components
            .iter()
            .filter(|component| !data_component(component) && !provider_component(component))
            .cloned()
            .collect::<Vec<_>>()
    };
    let has_ptv = |capsule: &RuntimeCapsule| {
        capsule
            .artifact_components
            .iter()
            .any(|component| component.component_id == PTV_INDEX_COMPONENT_ID)
    };
    if immutable(previous) != immutable(next) || has_ptv(previous) != has_ptv(next) {
        return Err(RuntimeError::GenerationMismatch);
    }
    validate_unchanged_policy(previous, next)
}
fn validate_unchanged_policy(
    previous: &RuntimeCapsule,
    next: &RuntimeCapsule,
) -> RuntimeResult<()> {
    let immutable = |capsule: &RuntimeCapsule| {
        capsule
            .artifact_components
            .iter()
            .filter(|component| !data_component(component) && !provider_component(component))
            .cloned()
            .collect::<Vec<_>>()
    };
    if immutable(previous) != immutable(next) {
        return Err(RuntimeError::GenerationMismatch);
    }
    let mut expected = previous.clone();
    // Initial custody (mode1) becomes an update (mode2). Policy is unchanged.
    expected.lifecycle_mode = 2;
    expected.capsule_id = next.capsule_id.clone();
    expected.generation = next.generation;
    expected.previous_capsule_digest = next.previous_capsule_digest.clone();
    expected.identity_snapshot_manifest_digest = next.identity_snapshot_manifest_digest.clone();
    expected.issued_at_ns = next.issued_at_ns;
    expected.not_before_ns = next.not_before_ns;
    expected.hard_expiry_ns = next.hard_expiry_ns;
    expected.artifact_components = next.artifact_components.clone();
    expected.routing_snapshot_digest = next.routing_snapshot_digest.clone();
    expected.provider_certification_registry_digest =
        next.provider_certification_registry_digest.clone();
    if expected.encode()? != next.encode()? {
        return Err(RuntimeError::GenerationMismatch);
    }
    Ok(())
}
pub(crate) fn provider_component(component: &ArtifactComponent) -> bool {
    component.required
        && component.schema_id == 1010
        && component.schema_version == 1
        && component.component_type == "canonical-authority"
        && matches!(
            component.component_id.as_str(),
            "openpc.routing.snapshot" | "openpc.provider.certification"
        )
}
pub(crate) fn data_component(component: &ArtifactComponent) -> bool {
    component.required
        && match component.component_id.as_str() {
            IDENTITY_SNAPSHOT_COMPONENT_ID => {
                component.schema_id == Profile::IdentitySnapshot.schema_id()
                    && component.schema_version == Profile::IdentitySnapshot.schema_version()
                    && component.component_type == "identity-snapshot"
            }
            WORKLOAD_PROFILE_COMPONENT_ID | HUMAN_PROFILE_COMPONENT_ID => {
                component.schema_id == Profile::IdentityProfile.schema_id()
                    && component.schema_version == Profile::IdentityProfile.schema_version()
                    && component.component_type == "identity-profile"
            }
            PTV_INDEX_COMPONENT_ID => {
                (component.schema_id == u64::from(PTV_TRANSACTION_INDEX_SCHEMA_ID) || component.schema_id == u64::from(pc_runtime_types::ptv_fact_schema::PTV_COVERED_INDEX_SCHEMA_ID))
                    && component.schema_version == 1
                    && component.component_type == PTV_INDEX_COMPONENT_TYPE
            }
            _ => false,
        }
}
impl RuntimeAgent {
    pub fn data_refresh_lineage(&self) -> RuntimeResult<Option<DataRefreshLineage>> {
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        validate_journal_lineage(self.wire()?, state)?;
        Ok(state.active_data_refresh.clone())
    }
    pub fn data_refresh_candidate(&self, signed_token: &[u8]) -> RuntimeResult<RuntimeCapsule> {
        let owner = self.wire()?;
        let token = owner.verifier.verify_activation_token(signed_token)?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let active = state
            .active
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let previous = owner.validate(&active.custody)?;
        if previous.digest()? == token.desired_generation_digest {
            if active.activation_token.as_deref() != Some(signed_token)
                || state.active_data_refresh.is_none()
            {
                return Err(RuntimeError::Replay);
            }
            return Ok(previous);
        }
        let next = owner.validate(
            state
                .prepared
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?,
        )?;
        if next.digest()? != token.desired_generation_digest {
            return Err(RuntimeError::GenerationMismatch);
        }
        if state
            .prepared_data_refresh
            .as_ref()
            .is_none_or(|lineage| lineage.capsule_digest() != &token.desired_generation_digest)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        validate_same_policy_data_refresh(&previous, &next)?;
        Ok(next)
    }
    pub fn prepare_data_refresh(
        &self,
        signed_capsule: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        now_ns: u64,
    ) -> RuntimeResult<Digest> {
        let next = self.wire()?.verifier.verify_capsule(&signed_capsule)?;
        self.with_active_capsule(|previous, _| validate_same_policy_data_refresh(previous, &next))?;
        let policy_lineage = {
            let guard = self
                .journal
                .lock()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            let state = guard
                .state()?
                .canonical
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?;
            lineage::for_preparation(self.wire()?, state, &next)?
        };
        self.prepare_capsule_with_lineage(signed_capsule, artifacts, now_ns, Some(policy_lineage))
    }
}

pub(crate) fn custody_snapshot(
    capsule: RuntimeCapsule,
    active: &crate::activation::Activation,
    state: &crate::activation::CanonicalJournal,
    fleet: &crate::RuntimeWireVerifier,
) -> RuntimeResult<ActiveDataSnapshot> {
    use base64ct::{Base64, Encoding};
    if active.custody.policy_lineage.as_ref() != state.active_data_refresh.as_ref() {
        return Err(RuntimeError::GenerationMismatch);
    }
    let previous_generation = state
        .freshness_lease
        .as_ref()
        .map(|signed| {
            let lease = fleet.verify_freshness_lease(signed)?;
            if lease.target_runtime_id != capsule.target_runtime_id
                || lease.fleet_id != capsule.fleet_id
                || lease.signer_id != capsule.signer_id
            {
                return Err(RuntimeError::TargetIdentity);
            }
            Ok(lease.lease_generation)
        })
        .transpose()?
        .unwrap_or(0);
    Ok(ActiveDataSnapshot {
        capsule,
        signed_capsule_base64: Base64::encode_string(&active.custody.signed_capsule),
        activation_receipt_base64: Base64::encode_string(&active.receipt),
        activation_token_base64: Base64::encode_string(
            active
                .activation_token
                .as_deref()
                .ok_or(RuntimeError::InvalidAuthorization)?,
        ),
        next_freshness_generation: previous_generation
            .checked_add(1)
            .ok_or(RuntimeError::BudgetExhausted)?,
        lineage: state.active_data_refresh.clone(),
        emergency_overlay: state
            .emergency_overlay
            .as_ref()
            .map(|installed| (installed.signed.clone(), installed.keys.clone())),
        previous_sizes: state.previous.iter().flat_map(|previous| &previous.custody.artifacts)
            .map(|(digest, bytes)| (digest.clone(), bytes.len() as u64)).collect(),
        artifacts: protocol::pack(&active.custody.artifacts),
    })
}
