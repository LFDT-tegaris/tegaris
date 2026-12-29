//! Passive signed-bootstrap support observation. Does not open or mutate the journal.
use super::*;

pub fn inspect_from_environment() -> TargetResult<()> {
    let config = TargetConfig::read()?;
    let key = read_hex(&config.bootstrap_public_key_file, 256)?;
    let manifest = read_target_bootstrap(&config.bootstrap_directory, &key)?;
    if manifest.target_runtime_id != config.target_id {
        return Err("profile inspection target differs".into());
    }
    let verifier = pc_policy_core::runtime_wire::Verifier::from_public_key_bytes(
        &manifest.fleet_runtime_public_key,
    ).map_err(|_| "profile inspection trust rejected")?;
    let profile = openpc_multi_rpc::runtime_profile::MrpcRuntimeProfile::verify(
        &verifier, &manifest.mrpc_runtime_profile,
    ).map_err(|_| "profile inspection signature rejected")?;
    let invocation = crate::runtime_target::invocation_profile::for_mrpc(&profile);
    let methods = ["eth_call", "eth_estimateGas", "eth_sendRawTransaction", "pc_getOperationStatus"]
        .map(|method| (method, invocation.capability_for_method(method).is_ok()));
    println!("{}", serde_json::json!({
        "targetId": manifest.target_runtime_id, "capsuleDigest": manifest.capsule_digest,
        "generation": manifest.capsule_generation, "profileId": profile.profile_id,
        "profileDigest": profile.semantic_digest().map_err(|_| "profile digest rejected")?,
        "invocationProfileId": invocation.profile_id, "methods": methods,
        "supportOnly": true, "servingProved": false,
    }));
    Ok(())
}
