//! Verify one historical data-refresh installation with the same native owner
//! used at admission. Archived custody neither renews expiry nor grants access.
use super::{ExpectedActivation, Failure, hex_bounded, key_file};
use openpc_runtime_agent::{
    RuntimeWireVerifier,
    data_refresh::{DataRefreshLineage, VerifiedDataRefreshEffect},
};
use pc_runtime_types::Digest;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RefreshInput {
    target_runtime_id: String,
    signer_id: String,
    public_key_file: PathBuf,
    fleet_public_key_file: PathBuf,
    capsule_digest: Digest,
    base_capsule_digest: Digest,
    refresh_id: String,
    generation: String,
    predecessor_digest: Digest,
    xds_version_digest: Digest,
    signed_capsule: String,
    activation_token: String,
    activation_receipt: String,
    lineage_cbor: String,
    records: Vec<ExpectedActivation>,
}

pub(super) fn verify(input: RefreshInput) -> Result<serde_json::Value, Failure> {
    fn rejected<T>(_: T) -> Failure { Failure::Rejected }
    if input.records.is_empty() || input.records.len() > 8 {
        return Err(Failure::Rejected);
    }
    let key = key_file(&input.public_key_file)?;
    let fleet_key = key_file(&input.fleet_public_key_file)?;
    let agent = RuntimeWireVerifier::from_public_key_bytes(&key).map_err(rejected)?;
    let fleet = RuntimeWireVerifier::from_public_key_bytes(&fleet_key).map_err(rejected)?;
    let lineage_bytes = hex_bounded(&input.lineage_cbor, 1_057_792).map_err(rejected)?;
    let lineage: DataRefreshLineage =
        ciborium::de::from_reader(lineage_bytes.as_slice()).map_err(rejected)?;
    if pc_policy_core::pc_cbor_1(&lineage) != lineage_bytes {
        return Err(Failure::Rejected);
    }
    let effect = VerifiedDataRefreshEffect::verify(
        &fleet,
        &agent,
        &input.signer_id,
        &input.predecessor_digest,
        &input.xds_version_digest,
        hex_bounded(&input.signed_capsule, 1_049_600).map_err(rejected)?,
        hex_bounded(&input.activation_token, 8192).map_err(rejected)?,
        hex_bounded(&input.activation_receipt, 8192).map_err(rejected)?,
        lineage,
    ).map_err(rejected)?;
    let capsule = effect.capsule();
    let (base, _) = effect.lineage().verify_historical_base(&fleet, capsule).map_err(rejected)?;
    if capsule.target_runtime_id != input.target_runtime_id
        || capsule.capsule_id != input.refresh_id
        || capsule.digest().map_err(rejected)? != input.capsule_digest
        || base.digest().map_err(rejected)? != input.base_capsule_digest
        || capsule.generation.to_string() != input.generation
    {
        return Err(Failure::Rejected);
    }
    let receipt = agent.verify_receipt(effect.activation_receipt()).map_err(rejected)?;
    for record in input.records {
        let at = record.reserved_at_ns.parse::<u64>().map_err(rejected)?;
        if record.capsule_digest != input.capsule_digest
            || at.to_string() != record.reserved_at_ns
            || receipt.observed_at_ns > at
        {
            return Err(Failure::Rejected);
        }
    }
    Ok(serde_json::json!({"verified":true,"authority":"NONE",
        "verificationKeyDigest":Digest::of(key),"fleetVerificationKeyDigest":Digest::of(fleet_key)}))
}
