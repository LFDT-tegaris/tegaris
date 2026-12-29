//! Historical native refresh custody. Verification establishes recorded installation,
//! never current source freshness or permission to serve.
use super::DataRefreshLineage;
use crate::{RuntimeCapsule, RuntimeWireVerifier};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};

pub struct VerifiedDataRefreshEffect {
    capsule: RuntimeCapsule,
    signed_capsule: Vec<u8>,
    activation_token: Vec<u8>,
    activation_receipt: Vec<u8>,
    lineage: DataRefreshLineage,
    xds_version: Digest,
}

impl VerifiedDataRefreshEffect {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
        expected_agent_signer: &str,
        expected_predecessor: &Digest,
        expected_xds_version: &Digest,
        signed_capsule: Vec<u8>,
        activation_token: Vec<u8>,
        activation_receipt: Vec<u8>,
        lineage: DataRefreshLineage,
    ) -> RuntimeResult<Self> {
        let capsule = verify_native_activation(
            fleet,
            agent,
            expected_agent_signer,
            expected_xds_version,
            &signed_capsule,
            &activation_token,
            &activation_receipt,
        )?;
        let (base, _) = lineage.verify_historical_base(fleet, &capsule)?;
        if (&base.digest()? == expected_predecessor
            && base.generation.checked_add(1) != Some(capsule.generation))
            || capsule.previous_capsule_digest.as_ref() != Some(expected_predecessor)
            || capsule.signer_id != base.signer_id
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Self {
            capsule,
            signed_capsule,
            activation_token,
            activation_receipt,
            lineage,
            xds_version: expected_xds_version.clone(),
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
    pub fn lineage(&self) -> &DataRefreshLineage {
        &self.lineage
    }
    pub fn xds_version(&self) -> &Digest {
        &self.xds_version
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify_native_activation(
    fleet: &RuntimeWireVerifier,
    agent: &RuntimeWireVerifier,
    expected_agent_signer: &str,
    expected_xds_version: &Digest,
    signed_capsule: &[u8],
    signed_token: &[u8],
    signed_receipt: &[u8],
) -> RuntimeResult<RuntimeCapsule> {
    let capsule = fleet.verify_capsule(signed_capsule)?;
    let token = fleet.verify_activation_token(signed_token)?;
    let receipt = agent.verify_receipt(signed_receipt)?;
    if token.expected_previous_generation_digest != capsule.previous_capsule_digest
        || token.target_runtime_id != capsule.target_runtime_id
        || token.desired_generation_digest != capsule.digest()?
        || &token.xds_version_digest != expected_xds_version
        || token.occurrence_id.is_empty()
        || receipt.signer_id != expected_agent_signer
        || receipt.target_runtime_id != capsule.target_runtime_id
        || receipt.capsule_digest != capsule.digest()?
        || receipt.contract_set_manifest_digest != capsule.contract_set_manifest_digest
        || receipt.complete_component_set_digest != capsule.complete_component_set_digest
        || receipt.status != 1
        || receipt.reason_code != "ACTIVE_LOCAL"
        || receipt.agent_sequence == 0
        || receipt.observed_at_ns < capsule.not_before_ns
        || receipt.observed_at_ns >= capsule.hard_expiry_ns
        || receipt.observed_at_ns < token.issued_at_ns
        || receipt.observed_at_ns >= token.expires_at_ns
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    Ok(capsule)
}
