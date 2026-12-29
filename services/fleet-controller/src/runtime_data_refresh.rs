//! Native effect custody and persistence on the existing Control owner.
pub use openpc_runtime_agent::data_refresh::VerifiedDataRefreshEffect;
use openpc_runtime_agent::{
    RuntimeCapsule, RuntimeWireVerifier,
    data_refresh::{DataRefreshLineage, verify_native_activation},
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
// A verified installed snapshot needs a fresh successor; never a signature bypass.
pub(crate) const CURRENT_DATA_EXPIRED: &str = "verified installed data expired";
pub mod queries;
mod snapshot;
pub use snapshot::VerifiedDataSnapshot;
pub(crate) fn expired_index(
    publication: &openpc_fact_service::ptv_publication::PtvIndexPublication,
) -> Result<bool, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "PTV clock unavailable")?
        .as_millis();
    Ok(now >= u128::from(publication.index().expires_at_ms()))
}
mod installation;
pub use installation::{DataRefreshInstallation, NativeDataSources, PreparedDataSources};
