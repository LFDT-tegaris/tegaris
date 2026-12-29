//! Preserve HTTP observation bytes while admitting explicit WSS observations.
use openpc_multi_rpc::{
    provider_connection::{ConnectionRecord, websocket_probe::WssProbeObservation},
    provider_probe::HashPinnedCallObservation,
};
use pc_runtime_types::Digest;
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum ProviderProbeObservation {
    Http(HashPinnedCallObservation),
    Websocket(WssProbeObservation),
}
impl ProviderProbeObservation {
    pub fn connection(&self) -> &ConnectionRecord {
        match self {
            Self::Http(value) => value.connection(),
            Self::Websocket(value) => value.connection(),
        }
    }
    pub fn content_digest(&self) -> Result<Digest, serde_json::Error> {
        serde_json::to_vec(self).map(Digest::of)
    }
}
