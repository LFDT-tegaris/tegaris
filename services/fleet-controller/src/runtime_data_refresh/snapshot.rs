//! Authenticate one atomic snapshot from the existing restricted native socket.
//! Current Identity/PTV source leases must still be acquired separately.
use super::*;
use base64ct::{Base64, Encoding};
use openpc_runtime_agent::{ArtifactAdmission, CapsuleTrust, data_refresh::ActiveDataSnapshot};
use std::collections::BTreeMap;

pub struct VerifiedDataSnapshot {
    previous_sizes: BTreeMap<Digest, u64>,
    capsule: RuntimeCapsule,
    signed_capsule: Vec<u8>,
    activation_token: Vec<u8>,
    activation_receipt: Vec<u8>,
    artifacts: BTreeMap<Digest, Vec<u8>>,
    lineage: Option<DataRefreshLineage>,
    emergency_overlay: Option<crate::runtime_target::TargetEmergencyDelivery>,
    next_freshness_generation: u64,
}
impl VerifiedDataSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        snapshot: ActiveDataSnapshot,
        trust: &CapsuleTrust,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
        expected_digest: &Digest,
        expected_xds_version: &Digest,
        admission: &dyn ArtifactAdmission,
    ) -> RuntimeResult<Self> {
        let decode = |text: &str| Base64::decode_vec(text).map_err(|_| RuntimeError::InvalidInput);
        let signed_capsule = decode(&snapshot.signed_capsule_base64)?;
        let activation_token = decode(&snapshot.activation_token_base64)?;
        let activation_receipt = decode(&snapshot.activation_receipt_base64)?;
        let capsule = verify_native_activation(
            fleet,
            agent,
            &trust.agent_signer_id,
            expected_xds_version,
            &signed_capsule,
            &activation_token,
            &activation_receipt,
        )?;
        if capsule != snapshot.capsule
            || &capsule.digest()? != expected_digest
            || capsule.target_runtime_id != trust.target_id
            || capsule.fleet_id != trust.fleet_id
            || capsule.signer_id != trust.fleet_signer_id
            || capsule.contract_set_manifest_digest != trust.contract_set_manifest_digest
            || capsule.schema_registry_digest != trust.schema_registry_digest
            || capsule.cose_purpose_registry_digest != trust.cose_purpose_registry_digest
            || capsule.complete_component_set_digest != trust.complete_component_set_digest
            || snapshot.next_freshness_generation == 0
        {
            return Err(RuntimeError::TargetIdentity);
        }
        let artifacts = snapshot.artifacts()?;
        let closure = if let Some(lineage) = &snapshot.lineage {
            let (base, _) = lineage.verify_historical_base(fleet, &capsule)?;
            admission.validate_data_refresh_bundle(&base, &capsule, &artifacts)?
        } else {
            admission.validate_bundle(&capsule, &artifacts)?
        };
        if closure != artifacts.keys().cloned().collect() {
            return Err(RuntimeError::InvalidInput);
        }
        let emergency_overlay = snapshot
            .installed_emergency_overlay()
            .map(|(signed, keys)| {
                fleet.verify_emergency_overlay_keys(signed, keys)?;
                Ok(crate::runtime_target::TargetEmergencyDelivery {
                    signed_overlay: signed.to_vec(),
                    deny_keys: keys.to_vec(),
                })
            })
            .transpose()?;
        Ok(Self {
            capsule,
            signed_capsule,
            activation_token,
            activation_receipt,
            artifacts,
            previous_sizes: snapshot.previous_sizes,
            lineage: snapshot.lineage,
            emergency_overlay,
            next_freshness_generation: snapshot.next_freshness_generation,
        })
    }
    pub fn capsule(&self) -> &RuntimeCapsule {
        &self.capsule
    }
    pub fn signed_capsule(&self) -> &[u8] {
        &self.signed_capsule
    }
    pub fn activation_token(&self) -> &[u8] {
        &self.activation_token
    }
    pub fn activation_receipt(&self) -> &[u8] {
        &self.activation_receipt
    }
    pub fn artifacts(&self) -> &BTreeMap<Digest, Vec<u8>> {
        &self.artifacts
    }
    pub fn staged_bytes(&self, candidate: &BTreeMap<Digest, Vec<u8>>) -> RuntimeResult<u64> {
        let mut sizes = self.previous_sizes.clone();
        for (digest, bytes) in self.artifacts.iter().chain(candidate) {
            sizes.insert(digest.clone(), bytes.len() as u64);
        }
        sizes.values().try_fold(0u64, |total, size| {
            total.checked_add(*size).ok_or(RuntimeError::ReplayCapacity)
        })
    }
    pub fn holds_emergency_overlay(
        &self,
        expected: &crate::runtime_target::TargetEmergencyDelivery,
    ) -> bool {
        self.emergency_overlay.as_ref() == Some(expected)
    }

    pub fn cigl_profiles(
        &self,
        fleet: &RuntimeWireVerifier,
        authority_signer: &str,
    ) -> RuntimeResult<BTreeMap<String, pc_policy_core::cigl::profile::ConfiguredMethodProfile>>
    {
        use openpc_runtime_agent::authority_artifact::AuthoritySourceBinding;
        use pc_policy_core::{
            cigl::profile::ConfiguredMethodProfile,
            invocation::{ConfigurationArtifactKind, decode_active_invocation_configuration},
        };
        let binding = AuthoritySourceBinding {
            artifact_id: "openpc.invocation.configuration".into(),
            artifact_class: 1,
            source_media_type: "application/cbor".into(),
            definition_digest: Digest::of(b"openpc.invocation.configuration-source.v1"),
            signer_id: authority_signer.into(),
            maximum_source_bytes: 4 * 1024 * 1024,
        };
        let (_, _, bytes) = binding.in_capsule(fleet, &self.capsule, &self.artifacts)?;
        let configuration = decode_active_invocation_configuration(bytes, &Digest::of(bytes))?;
        let mut profiles = BTreeMap::new();
        for artifact in configuration.resource_artifacts {
            if artifact.artifact_kind != ConfigurationArtifactKind::CiglProfile {
                continue;
            }
            if Digest::of(&artifact.payload_cbor) != artifact.artifact_digest {
                return Err(RuntimeError::InvalidDigest);
            }
            let profile = ConfiguredMethodProfile::from_cbor(&artifact.payload_cbor)?;
            if profiles
                .insert(profile.definition.profile_id.clone(), profile)
                .is_some()
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        Ok(profiles)
    }
    pub fn lineage(&self) -> Option<&DataRefreshLineage> {
        self.lineage.as_ref()
    }
    pub fn next_freshness_generation(&self) -> u64 {
        self.next_freshness_generation
    }
}
