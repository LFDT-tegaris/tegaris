//! An Identity-only readback of wallet revisions from the actual active target.
use super::reader_response::{ReaderError, json_response};
use crate::target_state::{ExplorerIdentityScope, ExplorerServingRegistration, TargetState};
use axum::body::{Body, to_bytes};
use base64ct::{Base64UrlUnpadded, Encoding};
use http::{Method, Request, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(super) const PATH: &str = "/internal/v1/explorer/identity-observation:read";
pub(super) const INSTALLATION_PATH: &str = "/internal/v1/explorer/installation-observation:read";
const MAX_REQUEST_BYTES: usize = 1024;
use super::reader_http::NANOS_PER_MILLISECOND;

#[derive(Clone)]
pub struct ExplorerIdentityPeer {
    pub uri: String,
    pub fingerprint: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationRequest {
    participant_id: String,
    privacy_domain_id: String,
    target_id: String,
    human_id: String,
    principal_id: String,
    explorer_binding: String,
}

#[derive(Serialize)]
struct ActiveWallet {
    wallet_binding_id: String,
    binding_epoch: String,
}

#[derive(Serialize)]
struct ObservationReply {
    participant_id: String,
    privacy_domain_id: String,
    target_id: String,
    human_id: String,
    principal_id: String,
    chain_id: String,
    genesis_hash: String,
    explorer_binding: String,
    valid_until_ms: u64,
    wallet_revisions: Vec<ActiveWallet>,
    identity_snapshot_digest: String,
    capsule_generation: String,
    activated_at_ms: u64,
}

fn uuid(value: &str) -> Result<Uuid, ReaderError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| id.to_string() == value)
        .ok_or(ReaderError::InvalidRequest)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallationScope {
    participant_id: String,
    privacy_domain_id: String,
    target_id: String,
}

#[derive(Serialize)]
struct InstallationReply {
    #[serde(flatten)]
    scope: InstallationScope,
    identity_snapshot_digest: String,
    chain_id: String,
    genesis_hash: String,
    explorer_binding: String,
    valid_until_ms: u64,
    capsule_generation: String,
    activated_at_ms: u64,
}

pub(super) async fn observe(
    target: &TargetState,
    registration: &ExplorerServingRegistration,
    request: Request<Body>,
) -> Result<Response<Body>, ReaderError> {
    use ReaderError::*;
    if request.method() != Method::POST
        || request.uri().query().is_some()
        || super::reader_http::single_header(request.headers(), header::CONTENT_TYPE)
            != Some("application/json")
        || super::reader_http::single_header(request.headers(), header::ACCEPT)
            != Some("application/json")
    {
        return Err(InvalidRequest);
    }
    let installation = request.uri().path() == INSTALLATION_PATH;
    let body = to_bytes(request.into_body(), MAX_REQUEST_BYTES)
        .await
        .map_err(|_| InvalidRequest)?;
    if installation {
        let scope: InstallationScope = serde_json::from_slice(&body).map_err(|_| InvalidRequest)?;
        if uuid(&scope.target_id)? != registration.target_id {
            return Err(AccessDenied);
        }
        let result = target
            .observe_explorer_installation(
                registration,
                uuid(&scope.participant_id)?,
                uuid(&scope.privacy_domain_id)?,
            )
            .map_err(|_| TemporarilyUnavailable)?;
        return Ok(json_response(
            StatusCode::OK,
            serde_json::to_vec(&InstallationReply {
                scope,
                identity_snapshot_digest: result.identity_snapshot_digest.as_str().to_owned(),
                chain_id: registration.chain_id.to_string(),
                genesis_hash: format!("0x{}", registration.genesis_digest.as_str()),
                explorer_binding: Base64UrlUnpadded::encode_string(&result.binding),
                valid_until_ms: result.valid_until_ns / NANOS_PER_MILLISECOND,
                capsule_generation: result.generation.to_string(),
                activated_at_ms: result.activated_at_ns / NANOS_PER_MILLISECOND,
            })
            .map_err(|_| TemporarilyUnavailable)?,
        ));
    }
    let input: ObservationRequest = serde_json::from_slice(&body).map_err(|_| InvalidRequest)?;
    if uuid(&input.target_id)? != registration.target_id {
        return Err(AccessDenied);
    }
    let scope = ExplorerIdentityScope {
        human_id: uuid(&input.human_id)?,
        principal_id: uuid(&input.principal_id)?,
        participant_id: uuid(&input.participant_id)?,
        privacy_domain_id: uuid(&input.privacy_domain_id)?,
    };
    let binding = super::viewer_proof::decode_base64_32(&input.explorer_binding)
        .map_err(|_| InvalidRequest)?;
    let observed = target
        .observe_explorer_wallets(&scope, registration, &binding)
        .map_err(|_| TemporarilyUnavailable)?;
    let result = ObservationReply {
        participant_id: input.participant_id,
        privacy_domain_id: input.privacy_domain_id,
        target_id: input.target_id,
        human_id: input.human_id,
        principal_id: input.principal_id,
        chain_id: registration.chain_id.to_string(),
        genesis_hash: format!("0x{}", registration.genesis_digest.as_str()),
        explorer_binding: Base64UrlUnpadded::encode_string(&binding),
        valid_until_ms: observed.valid_until_ns / NANOS_PER_MILLISECOND,
        wallet_revisions: observed
            .wallet_binding_epochs
            .into_iter()
            .map(|(id, epoch)| ActiveWallet {
                wallet_binding_id: id,
                binding_epoch: epoch.to_string(),
            })
            .collect(),
        identity_snapshot_digest: observed.identity_snapshot_digest.as_str().to_owned(),
        capsule_generation: observed.capsule_generation.to_string(),
        activated_at_ms: observed.activated_at_ns / NANOS_PER_MILLISECOND,
    };
    Ok(json_response(
        StatusCode::OK,
        serde_json::to_vec(&result).map_err(|_| TemporarilyUnavailable)?,
    ))
}
