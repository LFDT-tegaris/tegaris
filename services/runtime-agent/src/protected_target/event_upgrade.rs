//! Authenticated header admission only. The installed event session owner must
//! obtain current PDS/Broker authorization for commands and each log release.
use super::*;
use crate::broker_handoff::{
    BrokerWebsocketSession,
    protocol::{MAX_UPGRADE_HANDOFF_MS, PROTECTED_RPC_PATH},
};
use pc_policy_core::wallet_rpc::{
    socket_authentication::MAX_WALLET_SOCKET_LIFETIME_MS,
    websocket_upgrade::{WEBSOCKET_VERSION, WalletRpcUpgradeIntent},
};

/// Target-owned assembly hook; never supplied through request metadata. Creation
/// is synchronous and must retain no authority guard or perform provider I/O.
pub trait EventSocketSessionFactory: Send + Sync {
    fn maximum_lifetime_ms(&self) -> u64;
    fn create(
        &self,
        socket: crate::target_state::CapturedWalletSocket,
        trace: RequestTraceId,
    ) -> RuntimeResult<Box<dyn BrokerWebsocketSession>>;
}

fn one<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> RuntimeResult<&'a str> {
    let mut values = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let (_, value) = values.next().ok_or(RuntimeError::InvalidAuthorization)?;
    if values.next().is_some() {
        return Err(RuntimeError::InvalidAuthorization);
    }
    std::str::from_utf8(value).map_err(|_| RuntimeError::InvalidInput)
}

impl ProtectedTargetOwner {
    pub fn with_event_sockets(
        mut self,
        factory: Arc<dyn EventSocketSessionFactory>,
    ) -> RuntimeResult<Self> {
        if !(1..=MAX_WALLET_SOCKET_LIFETIME_MS).contains(&factory.maximum_lifetime_ms()) {
            return Err(RuntimeError::InvalidInput);
        }
        self.event_sockets = Some(factory);
        Ok(self)
    }

    pub(super) fn begin_event_upgrade(
        &self,
        generation: &EnvoyGeneration,
        headers: &[(String, Vec<u8>)],
        trace: &RequestTraceId,
    ) -> RuntimeResult<String> {
        let factory = self.event_sockets.as_ref().ok_or(RuntimeError::Denied)?;
        let intent = WalletRpcUpgradeIntent {
            method: one(headers, ":method")?.into(),
            authority: one(headers, ":authority")?.into(),
            path: one(headers, ":path")?.into(),
            websocket_key: one(headers, "sec-websocket-key")?.into(),
            websocket_version: one(headers, "sec-websocket-version")?.into(),
        };
        if intent.path != PROTECTED_RPC_PATH
            || one(headers, ":scheme")? != "https"
            || intent.websocket_version != WEBSOCKET_VERSION
            || !one(headers, "upgrade")?.eq_ignore_ascii_case("websocket")
            || !one(headers, "connection")?
                .split(',')
                .any(|value| value.trim().eq_ignore_ascii_case("upgrade"))
            || headers.iter().any(|(key, value)| {
                matches!(
                    key.as_str(),
                    "transfer-encoding" | "sec-websocket-extensions" | "sec-websocket-protocol"
                ) || (key == "content-length" && value != b"0")
            })
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let socket = self.state.admit_wallet_socket(
            headers,
            generation,
            trace,
            &intent,
            factory.maximum_lifetime_ms(),
            &self.broker,
        )?;
        let now = crate::target_state::wall_clock_ns()? / 1_000_000;
        let deadline = now
            .checked_add(MAX_UPGRADE_HANDOFF_MS)
            .ok_or(RuntimeError::InvalidInput)?
            .min(socket.authentication().expires_at_ms());
        let session = factory.create(socket, trace.clone())?;
        self.handoffs.publish_socket(session, &intent, deadline)
    }
}
