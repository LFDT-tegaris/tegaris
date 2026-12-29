//! Canonical event RPC wire identities, shared without policy-owner cycles.
use serde::{Deserialize, Serialize};
pub mod budget;
pub const SUBSCRIBE_METHOD: &str = "eth_subscribe";
pub const UNSUBSCRIBE_METHOD: &str = "eth_unsubscribe";
pub const LOGS_METHOD: &str = "eth_getLogs";
pub const CONTEXT_HEADER: &str = "x-openpc-event-context";
pub const RECORD_RELEASE_DOMAIN: &str = "openpc:event-record-release:v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventRecordReference {
    pub block_hash: String,
    pub transaction_hash: String,
    pub log_index: u64,
    pub record_digest: crate::Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventOperation {
    Read,
    Subscribe,
    Unsubscribe,
}
impl EventOperation {
    pub fn method(self) -> &'static str {
        match self {
            Self::Read => LOGS_METHOD,
            Self::Subscribe => SUBSCRIBE_METHOD,
            Self::Unsubscribe => UNSUBSCRIBE_METHOD,
        }
    }
}
