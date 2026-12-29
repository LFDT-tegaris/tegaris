//! Read-only occupancy hints. Native preparation remains the mutation fence.
use super::*;

pub(crate) fn defer_for_preparation(
    config: &Config,
    target: &str,
    own_capsule_id: Option<&str>,
) -> WorkerResult<bool> {
    let prepared = read_preparation(config, target)?;
    let now = now_ms()?.saturating_mul(1_000_000);
    // Data staging has no independent configuration intent. The journal
    // decides whether a successor can replace it under the activation mutex.
    Ok(prepared.is_some_and(|(capsule, is_data)| {
        !is_data
            && Some(capsule.capsule_id.as_str()) != own_capsule_id
            && now < capsule.hard_expiry_ns
    }))
}

pub(crate) fn defer_for_data_preparation(config: &Config, target: &str) -> WorkerResult<bool> {
    defer_for_preparation(config, target, None)
}

pub(super) fn read_preparation(config: &Config, target: &str) -> WorkerResult<Option<(RuntimeCapsule, bool)>> {
    let directory = Path::new("/runtime/agent").join(target);
    match fs::symlink_metadata(directory.join("activation.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("preparation custody inaccessible".into()),
        Ok(_) => (),
    }
    let stable = Digest::of(b"OpenPC R1 runtime primary registry v1");
    let fleet = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "preparation trust rejected")?;
    let agent = RuntimeWireSigner::from_secret_bytes(config.agent_key)
        .map_err(|_| "preparation receipt trust rejected")?;
    RuntimeAgent::read_canonical_preparation_kind(
        &CapsuleTrust {
            target_id: target.into(),
            fleet_id: "openpc-local-runtime-fleet".into(),
            fleet_signer_id: "openpc-local-fleet-signer".into(),
            agent_signer_id: "openpc-local-agent-signer".into(),
            contract_set_manifest_digest: stable.clone(),
            schema_registry_digest: stable.clone(),
            cose_purpose_registry_digest: stable,
            complete_component_set_digest: Digest::of(
                b"OpenPC R1 runtime complete component set v1",
            ),
        },
        &fleet.verifier().public_key_bytes(),
        &agent.verifier().public_key_bytes(),
        &directory,
        &RetainedAdmission { config, target },
    )
    .map_err(|_| "preparation custody rejected".into())
}
