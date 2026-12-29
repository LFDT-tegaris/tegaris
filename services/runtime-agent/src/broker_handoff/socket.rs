//! Trusted in-process socket session handoff, never deserialized from a caller.
use pc_policy_core::wallet_rpc::websocket_upgrade::WalletRpcUpgradeIntent;
use pc_runtime_types::RuntimeResult;
use std::{future::Future, pin::Pin};

pub type BrokerWebsocket =
    tokio_tungstenite::WebSocketStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>;
pub trait BrokerWebsocketSession: Send {
    fn event_context(&self) -> RuntimeResult<Option<pc_runtime_types::Digest>> {
        Ok(None)
    }
    fn run(
        self: Box<Self>,
        socket: BrokerWebsocket,
    ) -> Pin<Box<dyn Future<Output = RuntimeResult<()>> + Send>>;
}

pub(crate) fn intent_bytes(intent: &WalletRpcUpgradeIntent) -> RuntimeResult<Vec<u8>> {
    intent.digest()?;
    serde_json::to_vec(intent).map_err(|_| pc_runtime_types::RuntimeError::InvalidInput)
}
