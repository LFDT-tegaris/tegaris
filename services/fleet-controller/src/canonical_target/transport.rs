//! Data refresh keeps configuration meaning stable while receipts identify each
//! actual data capsule. Historical xDS bytes retain their signed identity.
use super::*;
use openpc_runtime_agent::{RuntimeWireVerifier, data_refresh::DataRefreshLineage};

pub(super) fn data_refresh_version(
    capsule: &RuntimeCapsule,
    resources: Digest,
) -> RuntimeResult<Digest> {
    const DATA_REFRESH_XDS_VERSION_DOMAIN: &str = "openpc:data-refresh-xds:v1";
    Ok(Digest::of(pc_runtime_types::canonical_bytes(&(
        DATA_REFRESH_XDS_VERSION_DOMAIN,
        capsule.digest()?,
        resources,
    ))?))
}

/// Select only an exact, authenticated historical representation. This never
/// rewrites an old version to contain the newer transport binding.
pub fn retained_data_refresh_resources(
    config: ProtectedListenerConfig<'_>,
    capsule: &RuntimeCapsule,
    lineage: &DataRefreshLineage,
    verifier: &RuntimeWireVerifier,
    stored_version: &Digest,
) -> RuntimeResult<BTreeMap<String, Vec<prost_types::Any>>> {
    if config.target_id != capsule.target_runtime_id
        || config.capsule_id != capsule.capsule_id
        || config.capsule_generation != capsule.generation
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let (base, _) = lineage.verify_historical_base(verifier, capsule)?;
    let historical = protected_resources(config)?;
    if AdsService::resource_version(&historical)? == *stored_version {
        return Ok(historical);
    }
    let configured = protected_resources(ProtectedListenerConfig {
        capsule_id: &base.capsule_id,
        capsule_generation: base.generation,
        ..config
    })?;
    if data_refresh_version(capsule, AdsService::resource_version(&configured)?)? != *stored_version
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    Ok(configured)
}
