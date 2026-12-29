//! Header-only upgrade on the kernel-authenticated private Broker channel.
//! The queued session owns all later frame authorization and delivery.
use crate::broker_handoff::{
    BrokerHandoffStore,
    protocol::{HANDOFF_HEADER, PROTECTED_RPC_PATH, SOCKET_PATH},
};
use axum::body::Body;
use http::{Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use pc_policy_core::wallet_rpc::websocket_upgrade::{WEBSOCKET_VERSION, WalletRpcUpgradeIntent};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::{future::Future, pin::Pin};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    },
};

pub(super) type SocketJob = Pin<Box<dyn Future<Output = RuntimeResult<()>> + Send>>;
const UPGRADE_TIMEOUT_MS: u64 = 5_000;

fn one<'a>(request: &'a Request<Incoming>, name: &str) -> RuntimeResult<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(RuntimeError::InvalidAuthorization)?;
    if values.next().is_some() {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(value)
}

pub(super) fn upgrade(
    store: &BrokerHandoffStore,
    mut request: Request<Incoming>,
    maximum_message_bytes: usize,
    jobs: &tokio::sync::mpsc::Sender<SocketJob>,
) -> RuntimeResult<Response<Body>> {
    if request.method() != http::Method::GET
        || request.uri().path() != SOCKET_PATH
        || request.uri().query().is_some()
        || !one(&request, "upgrade")?.eq_ignore_ascii_case("websocket")
        || !one(&request, "connection")?
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade"))
        || one(&request, "sec-websocket-version")? != WEBSOCKET_VERSION
        || request.headers().contains_key(header::TRANSFER_ENCODING)
        || request
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_some_and(|value| value.as_bytes() != b"0")
        || request.headers().contains_key("sec-websocket-protocol")
        || request.headers().contains_key("sec-websocket-extensions")
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let intent = WalletRpcUpgradeIntent {
        method: request.method().as_str().into(),
        authority: one(&request, "host")?.into(),
        path: PROTECTED_RPC_PATH.into(),
        websocket_key: one(&request, "sec-websocket-key")?.into(),
        websocket_version: WEBSOCKET_VERSION.into(),
    };
    let token = one(&request, HANDOFF_HEADER)?.to_owned();
    let session = store.take_socket(&token, &intent)?;
    let event_context = session.event_context()?;
    let accepted = derive_accept_key(intent.websocket_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(&mut request);
    let config = WebSocketConfig::default()
        .max_message_size(Some(maximum_message_bytes))
        .max_frame_size(Some(maximum_message_bytes))
        .write_buffer_size(pc_policy_core::event_stream::SOCKET_WRITE_BUFFER_BYTES)
        .max_write_buffer_size(
            maximum_message_bytes
                .checked_add(pc_policy_core::event_stream::SOCKET_WRITE_BUFFER_BYTES)
                .and_then(|bytes| bytes.checked_add(1))
                .ok_or(RuntimeError::InvalidInput)?,
        );
    jobs.try_send(Box::pin(async move {
        let upgraded = tokio::time::timeout(
            std::time::Duration::from_millis(UPGRADE_TIMEOUT_MS),
            on_upgrade,
        )
        .await
        .map_err(|_| RuntimeError::BudgetExhausted)?
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        session.run(socket).await
    }))
    .map_err(|_| RuntimeError::ReplayCapacity)?;
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    response.headers_mut().insert(
        header::UPGRADE,
        header::HeaderValue::from_static("websocket"),
    );
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("upgrade"),
    );
    response.headers_mut().insert(
        "sec-websocket-accept",
        header::HeaderValue::from_str(&accepted).map_err(|_| RuntimeError::InvalidInput)?,
    );
    if let Some(context) = event_context {
        response.headers_mut().insert(pc_runtime_types::event::CONTEXT_HEADER,
            header::HeaderValue::from_str(&format!("sha256:{}", context.as_str()))
                .map_err(|_| RuntimeError::InvalidInput)?);
    }
    Ok(response)
}
