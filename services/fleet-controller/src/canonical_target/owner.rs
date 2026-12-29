//! Closed native target adapters. Data refresh retains the same coordinator's
//! actual preparation, ADS ACK and one-use activation barrier.
use super::*;
use openpc_runtime_agent::{
    RuntimeWireVerifier,
    data_refresh::{DataRefreshClient, DataRefreshLineage},
};

pub(super) enum NativeTarget {
    Local(Arc<RuntimeAgent>),
    DataRefresh {
        client: DataRefreshClient,
        signed_freshness: Vec<u8>,
        signed_bootstrap: Vec<u8>,
        lineage: DataRefreshLineage,
    },
}
impl NativeTarget {
    pub(super) fn configured_capsule(
        &self,
        verifier: &RuntimeWireVerifier,
        capsule: &RuntimeCapsule,
    ) -> RuntimeResult<RuntimeCapsule> {
        match self {
            Self::Local(_) => Ok(capsule.clone()),
            Self::DataRefresh { lineage, .. } => lineage
                .verify_historical_base(verifier, capsule)
                .map(|(base, _)| base),
        }
    }
    pub(super) fn xds_version(
        &self,
        capsule: &RuntimeCapsule,
        resources: Digest,
    ) -> RuntimeResult<Digest> {
        match self {
            Self::Local(_) => Ok(resources),
            Self::DataRefresh { .. } => super::transport::data_refresh_version(capsule, resources),
        }
    }
    pub(super) fn prepare(
        &self,
        signed: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        now: u64,
    ) -> RuntimeResult<Digest> {
        match self {
            Self::Local(agent) => agent.prepare_capsule(signed, artifacts, now),
            Self::DataRefresh { client, .. } => client.prepare(signed, artifacts),
        }
    }
    pub(super) fn recover(
        &self,
        signed: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        now: u64,
    ) -> RuntimeResult<Digest> {
        match self {
            Self::Local(agent) => agent.recover_active_capsule(signed, artifacts, now),
            Self::DataRefresh { client, .. } => client.recover_current(signed, artifacts),
        }
    }
    pub(super) fn activate(&self, token: &[u8], now: u64) -> RuntimeResult<Vec<u8>> {
        match self {
            Self::Local(agent) => agent.activate_capsule_authorized(token, now),
            Self::DataRefresh {
                client,
                signed_freshness,
                signed_bootstrap,
                ..
            } => client.activate(token, signed_freshness, signed_bootstrap),
        }
    }
    pub(super) fn receipt_observation_ceiling(&self, local_now: u64) -> RuntimeResult<u64> {
        match self {
            Self::Local(_) => Ok(local_now),
            Self::DataRefresh { .. } => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|duration| duration.as_nanos().try_into().ok())
                .ok_or(RuntimeError::RuntimeUnavailable),
        }
    }
}
