//! Private HTTP protocol after mutual TLS admission. The serving target owns
//! current viewer and data decisions. Headers cannot provide an actor or scope.
use super::{
    identity_observation::{self, ExplorerIdentityPeer},
    read_request::{
        ExplorerReadRequest, PROOF_BYTES, REQUEST_BYTES, RESPONSE_BYTES, ReadOperation,
        TransactionsRequest,
    },
    reader_response::{ReaderDecision, ReaderError, VisibleResult, json_response, response},
    release::{
        BufferedDecision, ExplorerReleaseStore, ReadVersions, ReleaseContext, ReleaseError,
        ReleaseSubject,
    },
    viewer_proof::{
        AuthenticatedCoreLeaf, ExplorerProofError, ExplorerViewer, ViewerProofTrust,
        verify_viewer_proof,
    },
};
use crate::target_state::{
    ExplorerIdentityLease, ExplorerIdentityRejection, ExplorerServingRegistration, TargetState,
};
use axum::body::{Body, to_bytes};
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, header};
use pc_runtime_types::RuntimeResult;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::{convert::Infallible, future::Future, pin::Pin, sync::Arc, time::Duration};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

const READ_DEADLINE: Duration = Duration::from_secs(12);
const CONFIRM_DEADLINE: Duration = Duration::from_secs(2);
const MILLISECONDS_PER_SECOND: u64 = 1_000;
pub(super) const NANOS_PER_MILLISECOND: u64 = 1_000_000;
const HTTP_READ_BUFFER_BYTES: usize = 16 * 1024;

pub struct CoreClientCertificate {
    peer: String,
    fingerprint: [u8; 32],
}

impl CoreClientCertificate {
    /// Accept only the actual leaf from an already authenticated TLS stream.
    pub fn from_authenticated_leaf(der: &[u8]) -> RuntimeResult<Self> {
        use pc_runtime_types::RuntimeError::TargetIdentity;
        let (remaining, cert) = parse_x509_certificate(der).map_err(|_| TargetIdentity)?;
        if !remaining.is_empty() || !cert.validity().is_valid() {
            return Err(TargetIdentity);
        }
        let san = cert
            .subject_alternative_name()
            .map_err(|_| TargetIdentity)?
            .ok_or(TargetIdentity)?;
        let mut uri_names = san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::URI(uri) => Some(*uri),
                _ => None,
            });
        let peer = uri_names
            .next()
            .filter(|uri| !uri.is_empty())
            .ok_or(TargetIdentity)?;
        if uri_names.next().is_some() {
            return Err(TargetIdentity);
        }
        Ok(Self {
            peer: peer.to_owned(),
            fingerprint: Sha256::digest(der).into(),
        })
    }
}

#[derive(Clone, Copy)]
pub struct ExplorerRequestAuthority<'a> {
    target: &'a TargetState,
    registration: &'a ExplorerServingRegistration,
    viewer: &'a ExplorerViewer,
}

impl ExplorerRequestAuthority<'_> {
    pub fn acquire(&self) -> Result<ExplorerIdentityLease<'_>, ReaderError> {
        self.target
            .acquire_explorer_identity(self.viewer, self.registration)
            .map_err(|error| match error {
                ExplorerIdentityRejection::SignInRequired => ReaderError::SignInRequired,
                ExplorerIdentityRejection::WalletRequired => ReaderError::WalletRequired,
                ExplorerIdentityRejection::ProofExpired => ReaderError::ProofExpired,
                ExplorerIdentityRejection::AccessDenied => ReaderError::AccessDenied,
                ExplorerIdentityRejection::Unavailable => ReaderError::TemporarilyUnavailable,
            })
    }

    pub fn registration(&self) -> &ExplorerServingRegistration {
        self.registration
    }

    pub fn viewer(&self) -> &ExplorerViewer {
        self.viewer
    }
}

pub trait ExplorerReadOwner: Send + Sync {
    /// Acquire and check the data sources under current policy. Release the
    /// authority lease before provider I/O and reacquire it before deciding.
    fn read<'a>(
        &'a self,
        authority: ExplorerRequestAuthority<'a>,
        request: ExplorerReadRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ReaderDecision, ReaderError>> + Send + 'a>>;

    fn verify_release_anchor<'a>(
        &'a self,
        authority: ExplorerRequestAuthority<'a>,
        subject: &'a ReleaseSubject,
    ) -> Pin<Box<dyn Future<Output = Result<(), ReaderError>> + Send + 'a>>;

    fn current_versions(
        &self,
        authority: &ExplorerIdentityLease<'_>,
        subject: &ReleaseSubject,
    ) -> Result<ReadVersions, ReaderError>;
}

pub trait ExplorerDeploymentApproval: Send + Sync {
    fn require_current(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<(), ReaderError>> + Send + '_>>;
}

fn unix_millis() -> Result<u64, ReaderError> {
    Ok(
        crate::target_state::wall_clock_ns().map_err(|_| ReaderError::TemporarilyUnavailable)?
            / NANOS_PER_MILLISECOND,
    )
}

pub(super) fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

fn release_subject(request: &ExplorerReadRequest) -> Option<ReleaseSubject> {
    Some(match request {
        ExplorerReadRequest::Contracts(_) => ReleaseSubject::Contracts,
        ExplorerReadRequest::Contract(contract) => ReleaseSubject::Contract {
            address: contract.address.clone(),
            purpose: contract.purpose,
        },
        ExplorerReadRequest::Transactions(TransactionsRequest::Exact { hash, anchor, .. }) => {
            ReleaseSubject::ExactTransaction {
                hash: hash.clone(),
                anchor: anchor.clone(),
            }
        }
        ExplorerReadRequest::Transactions(TransactionsRequest::Page { anchor, .. }) => {
            ReleaseSubject::TransactionPage {
                anchor: anchor.clone(),
            }
        }
        ExplorerReadRequest::VisibleEvents(events) => ReleaseSubject::Events {
            hash: events.hash.clone(),
            anchor: events.anchor.clone(),
        },
        _ => return None,
    })
}

fn release_error(error: ReleaseError) -> ReaderError {
    match error {
        ReleaseError::Invalid | ReleaseError::Unavailable => ReaderError::TemporarilyUnavailable,
        ReleaseError::RestartPage => ReaderError::RestartPage,
    }
}

#[derive(Clone)]
pub struct ExplorerProofRegistration {
    pub issuer: String,
    pub audience: String,
    pub client_id: String,
    pub key_id: String,
    pub public_key: [u8; 32],
    pub core_peer: String,
    pub core_leaf_fingerprint: [u8; 32],
}

impl ExplorerProofRegistration {
    fn trust<'a>(&'a self, serving: &'a ExplorerServingRegistration) -> ViewerProofTrust<'a> {
        ViewerProofTrust {
            issuer: &self.issuer,
            audience: &self.audience,
            client_id: &self.client_id,
            scope_id: &serving.scope_id,
            chain_id: serving.chain_id,
            key_id: &self.key_id,
            public_key: &self.public_key,
            core_peer: &self.core_peer,
            core_leaf_fingerprint: &self.core_leaf_fingerprint,
        }
    }
}

pub struct ExplorerHttp {
    pub registration: ExplorerProofRegistration,
    pub serving: ExplorerServingRegistration,
    pub target: Arc<TargetState>,
    pub identity_peer: Option<ExplorerIdentityPeer>,
    pub owner: Arc<dyn ExplorerReadOwner>,
    pub deployment_approval: Arc<dyn ExplorerDeploymentApproval>,
    pub releases: ExplorerReleaseStore,
}

impl ExplorerHttp {
    pub async fn serve_connection(
        self: Arc<Self>,
        core: CoreClientCertificate,
        io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    ) -> Result<(), hyper::Error> {
        let peer = Arc::new(core);
        let service =
            hyper::service::service_fn(move |incoming: Request<hyper::body::Incoming>| {
                let http = self.clone();
                let core = peer.clone();
                async move {
                    let result = http.handle(&core, incoming.map(Body::new)).await;
                    Ok::<_, Infallible>(result)
                }
            });
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(HTTP_READ_BUFFER_BYTES)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(CONFIRM_DEADLINE)
            .serve_connection(hyper_util::rt::TokioIo::new(io), service)
            .await
    }

    pub async fn handle(
        &self,
        core: &CoreClientCertificate,
        request: Request<Body>,
    ) -> Response<Body> {
        if matches!(
            request.uri().path(),
            identity_observation::PATH | identity_observation::INSTALLATION_PATH
        ) {
            if !self.identity_peer.as_ref().is_some_and(|peer| {
                peer.uri != self.registration.core_peer
                    && peer.fingerprint != self.registration.core_leaf_fingerprint
                    && peer.uri == core.peer
                    && peer.fingerprint == core.fingerprint
            }) {
                return ReaderError::AccessDenied.response();
            }
            return match tokio::time::timeout(
                CONFIRM_DEADLINE,
                async {
                    self.deployment_approval.require_current().await?;
                    identity_observation::observe(&self.target, &self.serving, request).await
                },
            )
            .await
            {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => error.response(),
                Err(_) => ReaderError::TemporarilyUnavailable.response(),
            };
        }
        let deadline =
            if ReadOperation::from_path(request.uri().path()) == Some(ReadOperation::Release) {
                CONFIRM_DEADLINE
            } else {
                READ_DEADLINE
            };
        match tokio::time::timeout(deadline, self.process(core, request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => error.response(),
            Err(_) => ReaderError::TemporarilyUnavailable.response(),
        }
    }

    async fn process(
        &self,
        core: &CoreClientCertificate,
        request: Request<Body>,
    ) -> Result<Response<Body>, ReaderError> {
        use ReaderError::*;
        if core.peer != self.registration.core_peer
            || core.fingerprint != self.registration.core_leaf_fingerprint
        {
            return Err(AccessDenied);
        }
        let (parts, body) = request.into_parts();
        let proof = single_header(&parts.headers, header::AUTHORIZATION)
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|value| !value.is_empty() && value.len() <= PROOF_BYTES)
            .ok_or(SignInRequired)?;
        let leaf = AuthenticatedCoreLeaf {
            peer: &core.peer,
            fingerprint: &core.fingerprint,
        };
        let now = unix_millis()? / MILLISECONDS_PER_SECOND;
        let viewer =
            verify_viewer_proof(&self.registration.trust(&self.serving), &leaf, proof, now)
                .map_err(|error| match error {
                    ExplorerProofError::WrongPeer => AccessDenied,
                    ExplorerProofError::Invalid | ExplorerProofError::Expired => SignInRequired,
                })?;
        let authority = ExplorerRequestAuthority {
            target: &self.target,
            registration: &self.serving,
            viewer: &viewer,
        };
        authority.acquire()?;
        if parts.method != Method::POST
            || parts.uri.query().is_some()
            || single_header(&parts.headers, header::CONTENT_TYPE) != Some("application/json")
            || single_header(&parts.headers, header::ACCEPT) != Some("application/json")
        {
            return Err(InvalidRequest);
        }
        let operation = ReadOperation::from_path(parts.uri.path()).ok_or(NotFound)?;
        let raw = to_bytes(body, REQUEST_BYTES)
            .await
            .map_err(|_| InvalidRequest)?;
        let decoded = ExplorerReadRequest::decode(operation, &raw).map_err(|_| InvalidRequest)?;
        authority.acquire()?;
        let context = ReleaseContext {
            viewer: &viewer,
            target_id: self.serving.target_id,
            core_leaf_fingerprint: &core.fingerprint,
            exact_proof: proof,
        };
        if let ExplorerReadRequest::Release(release) = decoded {
            let decision = self
                .releases
                .consume(&context, &release.release_token)
                .map_err(release_error)?;
            let anchor = self
                .owner
                .verify_release_anchor(authority, decision.subject())
                .await;
            authority.acquire()?;
            anchor?;
            let approval = self.deployment_approval.require_current().await;
            let active = authority.acquire()?;
            approval?;
            let facts = active
                .explorer_fact_lease(decision.event_facts())
                .map_err(|_| TemporarilyUnavailable)?;
            facts.revalidate().map_err(|_| TemporarilyUnavailable)?;
            drop(active);
            let active = authority.acquire()?;
            let current = self.owner.current_versions(&active, decision.subject())?;
            viewer
                .check_expiry(unix_millis()? / MILLISECONDS_PER_SECOND)
                .map_err(|_| ProofExpired)?;
            active.human().map_err(|_| TemporarilyUnavailable)?;
            decision
                .verify_current_versions(current)
                .map_err(release_error)?;
            return Ok(response(StatusCode::NO_CONTENT, Body::empty(), false));
        }
        let release = release_subject(&decoded);
        let decision = self.owner.read(authority, decoded).await;
        // Discovery returns wallets and named positions directly to Core.
        // Check deployment approval here too, before acquiring the final lease.
        let approval = self.deployment_approval.require_current().await;
        let active = authority.acquire()?;
        approval?;
        match decision? {
            ReaderDecision::Sources {
                sources,
                anchor,
                versions,
                valid_until_ms,
            } if operation == ReadOperation::TransactionSources => {
                let subject = ReleaseSubject::TransactionPage { anchor };
                if versions != self.owner.current_versions(&active, &subject)? {
                    return Err(RestartPage);
                }
                if unix_millis()? >= valid_until_ms {
                    return Err(TemporarilyUnavailable);
                }
                checked_json(&sources)
            }
            ReaderDecision::Visible {
                result,
                versions,
                event_facts,
                valid_until_ms,
            } => {
                let subject = release
                    .filter(|subject| result.matches(subject.operation()))
                    .ok_or(TemporarilyUnavailable)?;
                let current = self.owner.current_versions(&active, &subject)?;
                if versions != current {
                    return Err(if subject.is_page() {
                        RestartPage
                    } else {
                        TemporarilyUnavailable
                    });
                }
                let result_digest = Sha256::digest(
                    serde_json::to_vec(&result).map_err(|_| TemporarilyUnavailable)?,
                )
                .into();
                let decision = BufferedDecision {
                    subject,
                    request_digest: Sha256::digest(raw).into(),
                    result_digest,
                    event_facts,
                    versions,
                };
                let token = self
                    .releases
                    .issue(
                        &context,
                        decision,
                        valid_until_ms.min(self.serving.valid_until_ns / NANOS_PER_MILLISECOND),
                        unix_millis()?,
                    )
                    .map_err(release_error)?;
                #[derive(Serialize)]
                struct VisibleReply {
                    #[serde(flatten)]
                    result: VisibleResult,
                    release_token: String,
                }
                checked_json(&VisibleReply {
                    result,
                    release_token: token,
                })
            }
            _ => Err(TemporarilyUnavailable),
        }
    }
}

fn checked_json(value: &impl Serialize) -> Result<Response<Body>, ReaderError> {
    let value = serde_json::to_vec(value).map_err(|_| ReaderError::TemporarilyUnavailable)?;
    if value.len() > RESPONSE_BYTES {
        return Err(ReaderError::TemporarilyUnavailable);
    }
    Ok(json_response(StatusCode::OK, value))
}
