//! Pinned WSS transport. DNS/destination policy and exact TLS identity are
//! admitted off-path; no URL, resolver, proxy or credential comes from a frame.
use super::{ConnectionError, PreparedEndpoint, ProviderTlsMaterial, now_ms};
use futures::{SinkExt, StreamExt};
use pc_runtime_types::Digest;
use rustls::{ClientConfig, pki_types::ServerName};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
use pc_policy_core::event_stream::SOCKET_WRITE_BUFFER_BYTES;

pub struct PreparedWebsocket {
    pub(super) endpoint: PreparedEndpoint,
    tls: Arc<ClientConfig>,
    maximum_message_bytes: usize,
    pub configuration_digest: Digest,
}

pub struct ProviderWebsocket {
    socket: WebSocketStream<TlsStream<TcpStream>>,
    maximum_message_bytes: usize,
    valid_until_ms: u64,
    expires: Instant,
}

impl PreparedWebsocket {
    pub(super) fn check_time(&self) -> Result<(), ConnectionError> {
        let now = now_ms()?;
        if now < self.endpoint.resolved_at_ms || now >= self.endpoint.valid_until_ms {
            return Err(ConnectionError::Expired);
        }
        Ok(())
    }
    pub fn prepare(
        endpoint: PreparedEndpoint,
        tls: impl Into<ProviderTlsMaterial>,
        maximum_message_bytes: usize,
    ) -> Result<Self, ConnectionError> {
        if endpoint.url.scheme() != "wss" {
            return Err(ConnectionError::Endpoint);
        }
        if !(1..=MAX_MESSAGE_BYTES).contains(&maximum_message_bytes) {
            return Err(ConnectionError::RequestLimit);
        }
        let tls = tls.into();
        tls.validate_size()?;
        let configuration_digest = Digest::of(pc_policy_core::pc_cbor_1(&(
            "openpc.provider-websocket-authority.v1",
            endpoint.authority_configuration_value(),
            tls.configuration_value(),
            maximum_message_bytes,
        )));
        Ok(Self {
            endpoint,
            tls: Arc::new(tls.into_config()?),
            maximum_message_bytes,
            configuration_digest,
        })
    }

    pub fn valid_until_ms(&self) -> u64 {
        self.endpoint.valid_until_ms
    }

    pub async fn connect(&self, deadline: Instant) -> Result<ProviderWebsocket, ConnectionError> {
        let now = now_ms()?;
        if now < self.endpoint.resolved_at_ms {
            return Err(ConnectionError::Expired);
        }
        let remaining = self
            .endpoint
            .valid_until_ms
            .checked_sub(now)
            .filter(|remaining| *remaining > 0)
            .ok_or(ConnectionError::Expired)?;
        let expires = Instant::now()
            .checked_add(Duration::from_millis(remaining))
            .ok_or(ConnectionError::Expired)?;
        timeout_at(deadline.min(expires), async {
            let tcp = TcpStream::connect(self.endpoint.addresses.as_slice())
                .await
                .map_err(|_| ConnectionError::Unavailable)?;
            if !self
                .endpoint
                .addresses
                .contains(&tcp.peer_addr().map_err(|_| ConnectionError::Destination)?)
            {
                return Err(ConnectionError::Destination);
            }
            let name = ServerName::try_from(self.endpoint.reference_identity.clone())
                .map_err(|_| ConnectionError::Tls)?;
            let tls = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|_| ConnectionError::Tls)?;
            let config = WebSocketConfig::default()
                .max_message_size(Some(self.maximum_message_bytes))
                .max_frame_size(Some(self.maximum_message_bytes))
                .write_buffer_size(SOCKET_WRITE_BUFFER_BYTES)
                .max_write_buffer_size(
                    self.maximum_message_bytes
                        .checked_add(SOCKET_WRITE_BUFFER_BYTES)
                        .and_then(|value| value.checked_add(1))
                        .ok_or(ConnectionError::RequestLimit)?,
                );
            let (socket, _) = tokio_tungstenite::client_async_with_config(
                self.endpoint.url.as_str(),
                tls,
                Some(config),
            )
            .await
            .map_err(|_| ConnectionError::Response)?;
            Ok(ProviderWebsocket {
                socket,
                maximum_message_bytes: self.maximum_message_bytes,
                valid_until_ms: self.endpoint.valid_until_ms,
                expires,
            })
        })
        .await
        .map_err(|_| ConnectionError::Expired)?
    }
}

impl ProviderWebsocket {
    fn deadline(&self, deadline: Instant) -> Result<Instant, ConnectionError> {
        if now_ms()? >= self.valid_until_ms || Instant::now() >= self.expires {
            return Err(ConnectionError::Expired);
        }
        Ok(deadline.min(self.expires))
    }

    pub async fn send_json(
        &mut self,
        value: &serde_json::Value,
        deadline: Instant,
    ) -> Result<(), ConnectionError> {
        let bytes = crate::rfc8785_canonical_bytes(value).map_err(|_| ConnectionError::Response)?;
        if bytes.is_empty() || bytes.len() > self.maximum_message_bytes {
            return Err(ConnectionError::RequestLimit);
        }
        let text = String::from_utf8(bytes).map_err(|_| ConnectionError::Response)?;
        timeout_at(
            self.deadline(deadline)?,
            self.socket.send(Message::Text(text.into())),
        )
        .await
        .map_err(|_| ConnectionError::Expired)?
        .map_err(|_| ConnectionError::Unavailable)
    }

    pub async fn next_json(
        &mut self,
        deadline: Instant,
    ) -> Result<serde_json::Value, ConnectionError> {
        let deadline = self.deadline(deadline)?;
        timeout_at(deadline, async {
            loop {
                match self.socket.next().await {
                    Some(Ok(Message::Text(text))) => {
                        return crate::parse_strict_json(text.as_bytes(), 16)
                            .map_err(|_| ConnectionError::Response);
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        self.socket
                            .flush()
                            .await
                            .map_err(|_| ConnectionError::Unavailable)?;
                    }
                    Some(Ok(_)) => return Err(ConnectionError::Response),
                    Some(Err(_)) | None => return Err(ConnectionError::Unavailable),
                }
            }
        })
        .await
        .map_err(|_| ConnectionError::Expired)?
    }

    pub async fn close(&mut self, deadline: Instant) -> Result<(), ConnectionError> {
        timeout_at(deadline, self.socket.close(None))
            .await
            .map_err(|_| ConnectionError::Expired)?
            .map_err(|_| ConnectionError::Unavailable)
    }
}
