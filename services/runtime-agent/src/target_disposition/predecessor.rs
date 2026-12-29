//! Exact historical data effect. Contains no artifact payloads or serving authority.
use crate::{
    RuntimeWireVerifier,
    data_refresh::{DataRefreshLineage, VerifiedDataRefreshEffect},
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};

// Two signed capsules (one inside CBOR lineage), two tokens, receipt and bounded
// delivery metadata fit below four MiB using the existing individual wire limits.
pub const DISPOSITION_READ_MAX_BYTES: usize = 4 * 1024 * 1024;
#[derive(Clone, Debug)]
pub struct HistoricalDataPredecessor {
    pub signed_capsule: Vec<u8>,
    pub activation_token: Vec<u8>,
    pub activation_receipt: Vec<u8>,
    pub lineage_cbor: Vec<u8>,
}
impl HistoricalDataPredecessor {
    pub fn validate_bounds(&self) -> RuntimeResult<()> {
        if self.signed_capsule.is_empty()
            || self.signed_capsule.len() > 1_048_576 + 1025
            || self.activation_token.is_empty()
            || self.activation_token.len() > 8192 + 1025
            || self.activation_receipt.is_empty()
            || self.activation_receipt.len() > 262_144 + 1025
            || self.lineage_cbor.is_empty()
            || self.lineage_cbor.len() > 2 * (1_048_576 + 8192 + 2050) + 1024
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
    pub fn verify(
        &self,
        fleet: &RuntimeWireVerifier,
        agent: &RuntimeWireVerifier,
        signer: &str,
        target: &str,
        expected: &Digest,
    ) -> RuntimeResult<VerifiedDataRefreshEffect> {
        self.validate_bounds()?;
        let capsule = fleet.verify_capsule(&self.signed_capsule)?;
        let token = fleet.verify_activation_token(&self.activation_token)?;
        if capsule.target_runtime_id != target || capsule.digest()? != *expected {
            return Err(RuntimeError::GenerationMismatch);
        }
        let lineage: DataRefreshLineage = ciborium::de::from_reader(self.lineage_cbor.as_slice())
            .map_err(|_| RuntimeError::InvalidInput)?;
        if pc_policy_core::pc_cbor_1(&lineage) != self.lineage_cbor {
            return Err(RuntimeError::CanonicalEncoding);
        }
        // Own original token/xDS, not the new activation's transport generation.
        VerifiedDataRefreshEffect::verify(
            fleet,
            agent,
            signer,
            capsule
                .previous_capsule_digest
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?,
            &token.xds_version_digest,
            self.signed_capsule.clone(),
            self.activation_token.clone(),
            self.activation_receipt.clone(),
            lineage,
        )
    }
}
