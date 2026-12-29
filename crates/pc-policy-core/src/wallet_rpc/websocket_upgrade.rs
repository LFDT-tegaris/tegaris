//! WebSocket admission uses a domain-separated digest for the one-use
//! wallet proof. HTTP requests retain their original body digest semantics.
use base64ct::{Base64, Encoding};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const UPGRADE_DIGEST_DOMAIN: &str = "openpc:wallet-rpc:websocket-upgrade:v1";
pub const WEBSOCKET_VERSION: &str = "13";
const WEBSOCKET_KEY_BYTES: usize = 16;
const WEBSOCKET_KEY_BASE64_BYTES: usize = 24;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletRpcUpgradeIntent {
    pub method: String,
    pub authority: String,
    pub path: String,
    pub websocket_key: String,
    pub websocket_version: String,
}

impl WalletRpcUpgradeIntent {
    pub fn digest(&self) -> RuntimeResult<[u8; 32]> {
        if self.method != "GET"
            || self.websocket_version != WEBSOCKET_VERSION
            || self.authority.is_empty()
            || self.authority.len() > 512
            || !self.authority.bytes().all(|byte| byte.is_ascii_graphic())
            || self
                .authority
                .bytes()
                .any(|byte| matches!(byte, b'@' | b'/' | b'\\' | b'?' | b'#'))
            || !self.path.starts_with('/')
            || self.path.len() > 2048
            || !self.path.bytes().all(|byte| byte.is_ascii_graphic())
            || self
                .path
                .bytes()
                .any(|byte| matches!(byte, b'?' | b'#' | b'\\'))
            || self.websocket_key.len() != WEBSOCKET_KEY_BASE64_BYTES
        {
            return Err(RuntimeError::InvalidInput);
        }
        let key =
            Base64::decode_vec(&self.websocket_key).map_err(|_| RuntimeError::InvalidInput)?;
        if key.len() != WEBSOCKET_KEY_BYTES || Base64::encode_string(&key) != self.websocket_key {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Sha256::digest(crate::pc_cbor_1(&[
            UPGRADE_DIGEST_DOMAIN,
            &self.method,
            &self.authority,
            &self.path,
            &self.websocket_key,
            &self.websocket_version,
        ]))
        .into())
    }
}
