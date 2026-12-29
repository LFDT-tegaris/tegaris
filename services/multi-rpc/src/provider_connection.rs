//! MRPC-CONTRACT-005 connection safety. These locally prepared objects are not
//! route admission or invocation authority. The routing owner must supply the
//! authenticated endpoint/policy and retain its eligibility fence through use.
mod endpoint;
mod owner;
mod tls;
pub mod websocket;
pub mod websocket_probe;

pub use endpoint::{
    DestinationPolicy, EndpointDescriptor, NetworkRange, PreparedEndpoint, Resolution,
};
pub use owner::{
    ConnectionLease, ConnectionRecord, ConnectionRegistry, ConnectionStatus,
    HttpConnectionSnapshot, WebsocketConnectionSnapshot,
};
pub use tls::{LocalTlsMaterial, ProviderTlsMaterial, ServerTlsMaterial};

use pc_runtime_types::Digest;

use reqwest::{
    Client,
    dns::{Addrs, Name, Resolve, Resolving},
};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConnectionError {
    #[error("provider endpoint rejected")]
    Endpoint,
    #[error("provider destination rejected")]
    Destination,
    #[error("provider TLS identity rejected")]
    Tls,
    #[error("provider connection expired")]
    Expired,
    #[error("provider request deadline exhausted")]
    DeadlineExceeded,
    #[error("provider transport unavailable")]
    Unavailable,
    #[error("peer reported service unavailable")]
    ServiceUnavailable,
    #[error("provider response rejected")]
    Response,
    #[error("provider request limit exceeded")]
    RequestLimit,
    #[error("provider connection generation changed")]
    Generation,
    #[error("provider connection is not installed")]
    NotInstalled,
    #[error("provider connection capacity exhausted")]
    Capacity,
    #[error("provider connection owner unavailable")]
    Owner,
}

impl ConnectionError {
    /// Closed internal diagnostics; never copy provider messages or endpoints.
    pub const fn diagnostic_category(self) -> &'static str {
        match self {
            Self::Endpoint => "ENDPOINT_REJECTED",
            Self::Destination => "DESTINATION_REJECTED",
            Self::Tls => "TLS_REJECTED",
            Self::Expired => "ENDPOINT_EXPIRED",
            Self::DeadlineExceeded => "DEADLINE_EXHAUSTED",
            Self::Unavailable => "TRANSPORT_UNAVAILABLE",
            Self::ServiceUnavailable => "SERVICE_UNAVAILABLE",
            Self::Response => "RESPONSE_REJECTED",
            Self::RequestLimit => "REQUEST_LIMIT",
            Self::Generation => "GENERATION_CHANGED",
            Self::NotInstalled => "CONNECTION_NOT_INSTALLED",
            Self::Capacity => "CONNECTION_CAPACITY",
            Self::Owner => "CONNECTION_OWNER_UNAVAILABLE",
        }
    }
}

/// A resolver containing only an already checked answer. It cannot query DNS,
/// even if the HTTP library unexpectedly asks for a different name.
struct PinnedResolver {
    hostname: String,
    addresses: Vec<SocketAddr>,
}
impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let matches = name.as_str() == self.hostname;
        let addresses = self.addresses.clone();
        Box::pin(async move {
            if !matches {
                return Err(std::io::Error::other("unbound destination").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// No caller-supplied URL, headers, proxy, redirect or DNS resolver is accepted
/// at dispatch. The result is still untrusted provider data: Broker must apply
/// its response contract, anchor checks and disclosure policy before release.
pub struct ProviderConnection {
    pub(crate) read_hint: Option<(u64, Digest, Digest)>,
    client: Client,
    read_client: Client,
    endpoint: PreparedEndpoint,
    expires: Instant,
    maximum_request_bytes: usize,
    maximum_response_bytes: usize,
    configuration_digest: Digest,
}

/// Closed transport details for the read-only provider probe. Never include
/// a URL, certificate, headers, peer address, or response body.
pub(crate) struct HttpExchangeDiagnostic {
    pub stage: &'static str,
    pub detail: Option<&'static str>,
    pub status: Option<u16>,
}

impl Default for HttpExchangeDiagnostic {
    fn default() -> Self {
        Self {
            stage: "request_validation",
            detail: None,
            status: None,
        }
    }
}

fn send_failure_detail(error: &reqwest::Error) -> &'static str {
    let mut cause = std::error::Error::source(error);
    let mut io_detail = None;
    while let Some(current) = cause {
        if current.is::<rustls::Error>() {
            return "TLS";
        }
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            io_detail = match io.kind() {
                ErrorKind::ConnectionRefused => Some("CONNECTION_REFUSED"),
                ErrorKind::ConnectionReset => Some("CONNECTION_RESET"),
                ErrorKind::ConnectionAborted => Some("CONNECTION_ABORTED"),
                ErrorKind::NetworkUnreachable => Some("NETWORK_UNREACHABLE"),
                ErrorKind::HostUnreachable => Some("HOST_UNREACHABLE"),
                ErrorKind::TimedOut => Some("IO_TIMEOUT"),
                _ => io_detail,
            };
        }
        cause = current.source();
    }
    io_detail.unwrap_or_else(|| {
        if error.is_timeout() {
            "HTTP_CLIENT_TIMEOUT"
        } else if error.is_connect() {
            "CONNECT"
        } else {
            "REQUEST_SEND"
        }
    })
}

impl ProviderConnection {
    pub fn prepare(
        endpoint: PreparedEndpoint,
        tls: impl Into<ProviderTlsMaterial>,
        maximum_request_bytes: usize,
        maximum_response_bytes: usize,
    ) -> Result<Self, ConnectionError> {
        if endpoint.url.scheme() != "https" {
            return Err(ConnectionError::Endpoint);
        }
        if maximum_request_bytes == 0
            || maximum_response_bytes == 0
            || maximum_request_bytes > 16 * 1024 * 1024
            || maximum_response_bytes > 16 * 1024 * 1024
        {
            return Err(ConnectionError::RequestLimit);
        }
        let remaining = endpoint
            .valid_until_ms
            .checked_sub(now_ms()?)
            .filter(|v| *v > 0)
            .ok_or(ConnectionError::Expired)?;
        let expires = Instant::now()
            .checked_add(Duration::from_millis(remaining))
            .ok_or(ConnectionError::Expired)?;
        let tls = tls.into();
        tls.validate_size()?;
        use ciborium::value::Value;
        let configuration_digest = Digest::of(pc_policy_core::pc_cbor_1(&Value::Array(vec![
            Value::Text("openpc.provider-connection-authority.v1".into()),
            endpoint.authority_configuration_value(),
            tls.configuration_value(),
            Value::Integer((maximum_request_bytes as u64).into()),
            Value::Integer((maximum_response_bytes as u64).into()),
        ])));
        let tls = tls.into_config()?;
        let build_client = |idle| Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(idle)
            .pool_idle_timeout(Duration::from_secs(3))
            .dns_resolver(Arc::new(PinnedResolver {
                hostname: endpoint.reference_identity.clone(),
                addresses: endpoint.addresses.clone(),
            }))
            .tls_backend_preconfigured(tls.clone())
            .build()
            .map_err(|_| ConnectionError::Tls);
        let client = build_client(0)?;
        // Only a protected READ may reuse the three parallel sockets of this
        // pinned endpoint generation. Every exchange still checks the lease,
        // destination, deadline and response limits. Never pool submissions.
        let read_client = build_client(3)?;
        Ok(Self {
            read_hint: None,
            client,
            read_client,
            endpoint,
            expires,
            maximum_request_bytes,
            maximum_response_bytes,
            configuration_digest,
        })
    }

    /// Closed mapping for protected contract reads only. Submission transport
    /// keeps its separate durable outcome and ambiguity semantics.
    pub async fn post_contract_read(
        &self,
        body: Vec<u8>,
        deadline: Instant,
        limit: usize,
    ) -> Result<Vec<u8>, pc_runtime_types::RuntimeError> {
        use pc_runtime_types::RuntimeError as E;
        let mut diagnostic = HttpExchangeDiagnostic::default();
        self.post_json_inner(&self.read_client, body, deadline, limit, &mut diagnostic, true).await.map_err(|error| {
            let failure = match error {
                ConnectionError::DeadlineExceeded | ConnectionError::RequestLimit => E::BudgetExhausted,
                ConnectionError::Expired | ConnectionError::Generation => E::GenerationMismatch,
                ConnectionError::Unavailable | ConnectionError::ServiceUnavailable => E::ReadProviderUnavailable,
                ConnectionError::Response if diagnostic.detail == Some("HTTP_STATUS") => match diagnostic.status {
                    Some(429) => E::ReadRateLimited,
                    Some(408 | 500 | 502 | 503 | 504) => E::ReadProviderUnavailable,
                    _ => E::ResponseWithheld,
                },
                ConnectionError::Response if diagnostic.detail == Some("BODY_READ") => E::ReadProviderUnavailable,
                ConnectionError::Response => E::ResponseWithheld,
                _ => E::RuntimeUnavailable,
            };
            eprintln!("{}",serde_json::json!({"event":"read_transport_failure","stage":diagnostic.stage,
                "category":error.diagnostic_category(),"detail":diagnostic.detail,"status":diagnostic.status,
                "remainingMs":deadline.saturating_duration_since(Instant::now()).as_millis()}));
            failure
        })
    }

    pub async fn post_json(
        &self,
        body: Vec<u8>,
        request_deadline: Instant,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.post_json_with_response_limit(body, request_deadline, self.maximum_response_bytes)
            .await
    }

    /// A narrower observation budget is enforced while receiving the body,
    /// before JSON allocation. It never widens the admitted connection ceiling.
    pub async fn post_json_with_response_limit(
        &self,
        body: Vec<u8>,
        request_deadline: Instant,
        response_limit: usize,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.post_json_inner(
            &self.client,
            body,
            request_deadline,
            response_limit,
            &mut HttpExchangeDiagnostic::default(),
            false,
        )
        .await
    }

    /// Event metadata and log partitions are idempotent reads on this pinned endpoint.
    pub async fn post_event_read(
        &self,
        body: Vec<u8>,
        deadline: Instant,
        limit: usize,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.post_json_inner(
            &self.read_client,
            body,
            deadline,
            limit,
            &mut HttpExchangeDiagnostic::default(),
            false,
        )
        .await
    }

    pub(crate) async fn post_probe_json(
        &self,
        body: Vec<u8>,
        request_deadline: Instant,
        diagnostic: &mut HttpExchangeDiagnostic,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.post_json_inner(
            &self.client,
            body,
            request_deadline,
            self.maximum_response_bytes,
            diagnostic,
            false,
        )
        .await
    }

    /// Distinguish a 503 only after the pinned peer and destination are verified.
    pub async fn post_json_with_service_unavailable(
        &self,
        body: Vec<u8>,
        request_deadline: Instant,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.post_json_inner(
            &self.client,
            body,
            request_deadline,
            self.maximum_response_bytes,
            &mut HttpExchangeDiagnostic::default(),
            true,
        )
        .await
    }

    async fn post_json_inner(
        &self,
        client: &Client,
        body: Vec<u8>,
        request_deadline: Instant,
        response_limit: usize,
        diagnostic: &mut HttpExchangeDiagnostic,
        distinguish_unavailable: bool,
    ) -> Result<Vec<u8>, ConnectionError> {
        let response_limit = response_limit.min(self.maximum_response_bytes);
        if response_limit == 0 {
            return Err(ConnectionError::RequestLimit);
        }
        if body.is_empty() || body.len() > self.maximum_request_bytes {
            return Err(ConnectionError::RequestLimit);
        }
        diagnostic.stage = "before_dispatch";
        self.check_time()?;
        let deadline = self.expires.min(request_deadline);
        if deadline <= Instant::now() {
            return Err(if request_deadline < self.expires {
                ConnectionError::DeadlineExceeded
            } else {
                ConnectionError::Expired
            });
        }
        diagnostic.stage = "await_response_headers";
        timeout_at(deadline, async {
            let mut response = client
                .post(self.endpoint.url.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::ACCEPT, "application/json")
                .body(body)
                .send()
                .await
                .map_err(|error| {
                    diagnostic.detail = Some(send_failure_detail(&error));
                    ConnectionError::Unavailable
                })?;
            diagnostic.stage = "validate_response_headers";
            diagnostic.status = Some(response.status().as_u16());
            if !response
                .remote_addr()
                .is_some_and(|a| self.endpoint.addresses.contains(&a))
            {
                diagnostic.detail = Some("DESTINATION");
                return Err(ConnectionError::Response);
            }
            if !response.status().is_success() {
                diagnostic.detail = Some("HTTP_STATUS");
                return Err(
                    if distinguish_unavailable
                        && response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
                    {
                        ConnectionError::ServiceUnavailable
                    } else {
                        ConnectionError::Response
                    },
                );
            }
            if response
                .content_length()
                .is_some_and(|n| n > response_limit as u64)
            {
                diagnostic.detail = Some("CONTENT_LENGTH");
                return Err(ConnectionError::Response);
            }
            if response
                .headers()
                .contains_key(reqwest::header::CONTENT_ENCODING)
            {
                diagnostic.detail = Some("CONTENT_ENCODING");
                return Err(ConnectionError::Response);
            }
            diagnostic.stage = "receive_response_body";
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| {
                diagnostic.detail = Some("BODY_READ");
                ConnectionError::Response
            })? {
                if chunk.len() > response_limit - bytes.len() {
                    diagnostic.detail = Some("BODY_LIMIT");
                    return Err(ConnectionError::Response);
                }
                bytes.extend_from_slice(&chunk);
            }
            diagnostic.stage = "after_receive";
            self.check_time()?;
            Ok(bytes)
        })
        .await
        .map_err(|_| {
            if request_deadline < self.expires {
                ConnectionError::DeadlineExceeded
            } else {
                ConnectionError::Expired
            }
        })?
    }

    fn check_time(&self) -> Result<(), ConnectionError> {
        let now = now_ms()?;
        if now < self.endpoint.resolved_at_ms
            || now >= self.endpoint.valid_until_ms
            || Instant::now() >= self.expires
        {
            return Err(ConnectionError::Expired);
        }
        Ok(())
    }
}

pub(super) fn now_ms() -> Result<u64, ConnectionError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .ok_or(ConnectionError::Expired)
}
