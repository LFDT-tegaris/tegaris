//! Authenticated host consumer of the committed internal Control transport.
//! Bootstrap binds original custody; TLS proves current Control readback. Neither
//! a signed bootstrap nor a successful connection alone grants serving authority.
use super::TargetBootstrapManifest;
use crate::target_disposition_transport::{
    AcknowledgeDispositionRequest, AcknowledgeDispositionResponse, ReadDispositionRequest,
    ReadDispositionResponse, ReadOriginalConfirmationResponse,
};
use openpc_runtime_agent::{
    RuntimeAgent,
    target_disposition::{
        AuthorityError, AuthorityFuture, CurrentTargetDisposition, DispositionReconciliation,
        HistoricalTargetConfirmation, TargetDispositionAuthority,
    },
};
use pc_runtime_types::{
    Digest, RuntimeError, RuntimeResult,
    target_disposition::{
        TargetDispositionAction, TargetDispositionIdentity, TargetDispositionSource,
    },
};
use serde::{Deserialize, Serialize};
use std::{env, fs, io::Read, path::Path, sync::Arc, time::Duration};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

/// Inside the existing Fleet-signed bootstrap, populated only by the canonical
/// original-work/readback owner. This carries no trust key or readiness flag.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetDispositionBootstrap {
    pub target: TargetDispositionIdentity,
    pub source: TargetDispositionSource,
    /// Authenticated historical custody only, derived from the completed exact
    /// discovery issuer and the original signed admission by the SQL owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_predecessor: Option<TargetDispositionIdentity>,
}
impl TargetDispositionBootstrap {
    pub(super) fn validate(&self, manifest: &TargetBootstrapManifest) -> RuntimeResult<()> {
        self.target.validate()?;
        self.source.validate()?;
        if self.target.target_id != manifest.target_runtime_id
            || self.target.participant_id != manifest.participant_id
            || self.target.privacy_domain_id != manifest.privacy_domain_id
        {
            return Err(RuntimeError::TargetIdentity);
        }
        if let Some(lineage) = &manifest.data_refresh {
            let verifier = openpc_runtime_agent::RuntimeWireVerifier::from_public_key_bytes(
                &manifest.fleet_runtime_public_key,
            )?;
            let base = verifier.verify_capsule(lineage.base_signed_capsule())?;
            let token = verifier.verify_activation_token(lineage.base_activation_token())?;
            if lineage.capsule_digest() != &manifest.capsule_digest
                || base.target_runtime_id != manifest.target_runtime_id
                || base.digest()? != self.source.capsule_digest
                || base.capsule_id != self.source.runtime_configuration_generation_id
                || base.previous_capsule_digest != self.source.predecessor_capsule_digest
                || token.desired_generation_digest != self.source.capsule_digest
                || token.xds_version_digest != self.source.xds_version_digest
                || token.expected_previous_generation_digest
                    != self.source.predecessor_capsule_digest
                || token.target_runtime_id != manifest.target_runtime_id
            {
                return Err(RuntimeError::TargetIdentity);
            }
        } else if self.source.capsule_digest != manifest.capsule_digest {
            return Err(RuntimeError::TargetIdentity);
        }
        if let Some(previous) = &self.credential_predecessor {
            previous.validate()?;
            if previous.participant_id != self.target.participant_id
                || previous.privacy_domain_id != self.target.privacy_domain_id
                || previous.target_id != self.target.target_id
                || previous.principal_id != self.target.principal_id
                || previous.principal_epoch != self.target.principal_epoch
                || previous.credential_id == self.target.credential_id
                || previous.certificate_digest == self.target.certificate_digest
                || previous.credential_epoch.checked_add(1) != Some(self.target.credential_epoch)
            {
                return Err(RuntimeError::TargetIdentity);
            }
        }
        Ok(())
    }
}

/// Only constructor verifies a TLS endpoint, installed CA/server name and the
/// actual certificate's target URI/digest against the signed bootstrap identity.
/// No insecure channel constructor or caller-produced currentness capability.
struct ControlDispositionClient {
    channel: Channel,
}
impl ControlDispositionClient {
    fn from_environment(binding: &TargetDispositionBootstrap) -> RuntimeResult<Self> {
        let endpoint = required("ENDPOINT")?;
        let uri: http::Uri = endpoint.parse().map_err(|_| RuntimeError::InvalidInput)?;
        if uri.scheme_str() != Some("https")
            || uri.authority().is_none()
            || uri.path_and_query().is_some_and(|p| p.as_str() != "/")
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let certificate = input("CERT_FILE", 64 * 1024)?;
        let identity = crate::runtime_tls::target_identity_from_pem(&certificate)?;
        if identity.target_id != binding.target.target_id
            || identity.certificate_fingerprint != binding.target.certificate_digest
        {
            return Err(RuntimeError::TargetIdentity);
        }
        let server_name = required("SERVER_NAME")?;
        if server_name.is_empty() {
            return Err(RuntimeError::InvalidInput);
        }
        let tls = ClientTlsConfig::new()
            .domain_name(server_name)
            .ca_certificate(Certificate::from_pem(input("CA_FILE", 64 * 1024)?))
            .identity(Identity::from_pem(
                certificate,
                input("TLS_KEY_FILE", 16 * 1024)?,
            ));
        let channel = Endpoint::from_shared(endpoint)
            .map_err(|_| RuntimeError::InvalidInput)?
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .tls_config(tls)
            .map_err(|_| RuntimeError::InvalidAuthorization)?
            .connect_lazy();
        Ok(Self { channel })
    }
}
fn authority_status(status: tonic::Status) -> AuthorityError {
    use tonic::Code;
    match status.code() {
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Unknown => {
            AuthorityError::Unavailable
        }
        Code::PermissionDenied | Code::Unauthenticated => {
            AuthorityError::Rejected(RuntimeError::TargetIdentity)
        }
        _ => AuthorityError::Rejected(RuntimeError::InvalidAuthorization),
    }
}
impl TargetDispositionAuthority for ControlDispositionClient {
    fn read_current(&self, challenge: [u8; 32]) -> AuthorityFuture<'_, CurrentTargetDisposition> {
        Box::pin(async move {
            let mut grpc = tonic::client::Grpc::new(self.channel.clone())
                .max_decoding_message_size(
                    openpc_runtime_agent::target_disposition::DISPOSITION_READ_MAX_BYTES,
                )
                .max_encoding_message_size(128);
            grpc.ready()
                .await
                .map_err(|_| AuthorityError::Unavailable)?;
            let mut request = tonic::Request::new(ReadDispositionRequest {
                challenge: challenge.to_vec(),
            });
            request.set_timeout(Duration::from_secs(5));
            let response = grpc.unary(request,
                http::uri::PathAndQuery::from_static("/openpc.internal.runtime.v1.TargetDispositionService/ReadCurrent"),
                tonic_prost::ProstCodec::<ReadDispositionRequest, ReadDispositionResponse>::default())
                .await.map_err(authority_status)?.into_inner();
            Ok(CurrentTargetDisposition {
                challenge: response.challenge,
                established: response.established,
                revision: response.revision,
                admission_digest: response.admission_digest,
                signed_delivery: response.signed_delivery,
                signed_acknowledgement: response.signed_acknowledgement,
                historical_predecessor: response.historical_predecessor.map(Into::into),
            })
        })
    }
    fn read_original_confirmation(
        &self,
        challenge: [u8; 32],
    ) -> AuthorityFuture<'_, HistoricalTargetConfirmation> {
        Box::pin(async move {
            let mut grpc = tonic::client::Grpc::new(self.channel.clone())
                .max_decoding_message_size(
                    openpc_runtime_agent::target_disposition::DISPOSITION_READ_MAX_BYTES,
                )
                .max_encoding_message_size(128);
            grpc.ready()
                .await
                .map_err(|_| AuthorityError::Unavailable)?;
            let mut request = tonic::Request::new(ReadDispositionRequest {
                challenge: challenge.to_vec(),
            });
            request.set_timeout(Duration::from_secs(5));
            let response=grpc.unary(request,
                http::uri::PathAndQuery::from_static("/openpc.internal.runtime.v1.TargetDispositionService/ReadOriginalConfirmation"),
                tonic_prost::ProstCodec::<ReadDispositionRequest, ReadOriginalConfirmationResponse>::default())
                .await.map_err(authority_status)?.into_inner();
            Ok(HistoricalTargetConfirmation {
                challenge: response.challenge,
                revision: response.revision,
                admission_digest: response.admission_digest,
                signed_delivery: response.signed_delivery,
                signed_acknowledgement: response.signed_acknowledgement,
                historical_predecessor: response.historical_predecessor.map(Into::into),
            })
        })
    }
    fn acknowledge<'a>(
        &'a self,
        digest: &'a Digest,
        acknowledgement: &'a [u8],
    ) -> AuthorityFuture<'a, ()> {
        Box::pin(async move {
            let mut grpc = tonic::client::Grpc::new(self.channel.clone())
                .max_decoding_message_size(128)
                .max_encoding_message_size(20 * 1024);
            grpc.ready()
                .await
                .map_err(|_| AuthorityError::Unavailable)?;
            let mut request = tonic::Request::new(AcknowledgeDispositionRequest {
                delivery_digest: digest.as_str().into(),
                signed_acknowledgement: acknowledgement.to_vec(),
            });
            request.set_timeout(Duration::from_secs(5));
            grpc.unary(
                request,
                http::uri::PathAndQuery::from_static(
                    "/openpc.internal.runtime.v1.TargetDispositionService/Acknowledge",
                ),
                tonic_prost::ProstCodec::<
                    AcknowledgeDispositionRequest,
                    AcknowledgeDispositionResponse,
                >::default(),
            )
            .await
            .map_err(authority_status)?;
            Ok(())
        })
    }
}

/// Before listeners, including for a suspended bootstrap: install/ACK an exact
/// withdrawal first. Missing binding/keys/current authority remains fenced.
pub async fn establish_target_disposition(
    agent: &RuntimeAgent,
    manifest: &TargetBootstrapManifest,
) -> RuntimeResult<TargetDispositionAction> {
    let binding = manifest
        .target_disposition
        .as_ref()
        .ok_or(RuntimeError::RuntimeUnavailable)?;
    binding.validate(manifest)?;
    let authority = Arc::new(ControlDispositionClient::from_environment(binding)?);
    let control = hex_input("CONTROL_PUBLIC_KEY_FILE", 130)?;
    let acknowledgement: [u8; 32] = hex_input("ACK_SECRET_FILE", 32)?
        .try_into()
        .map_err(|_| RuntimeError::InvalidInput)?;
    agent.install_target_disposition_owner_with_credential_predecessor(
        binding.target.clone(),
        binding.source.clone(),
        &control,
        acknowledgement,
        authority,
        binding.credential_predecessor.clone(),
    )?;
    // Withdrawal is a successful durable reconciliation. The caller must keep
    // listeners closed and release journal custody for the activation owner.
    match agent.reconcile_target_disposition().await? {
        DispositionReconciliation::Verified(action) => Ok(action),
        DispositionReconciliation::ObservationUnavailable => Err(RuntimeError::RuntimeUnavailable),
    }
}

pub async fn refresh_target_disposition(agent: &RuntimeAgent) -> RuntimeResult<()> {
    agent.reconcile_target_disposition().await?;
    agent.require_current_target_disposition()
}

fn required(suffix: &str) -> RuntimeResult<String> {
    env::var(format!("OPENPC_TARGET_DISPOSITION_{suffix}"))
        .map_err(|_| RuntimeError::RuntimeUnavailable)
}
fn input(suffix: &str, maximum: usize) -> RuntimeResult<Vec<u8>> {
    let path = required(suffix)?;
    let mut bytes = Vec::new();
    fs::File::open(Path::new(&path))
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(bytes)
}
fn hex_input(suffix: &str, maximum: usize) -> RuntimeResult<Vec<u8>> {
    let bytes = input(suffix, maximum * 2 + 2)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| RuntimeError::InvalidInput)?
        .trim();
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() > maximum * 2
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(RuntimeError::InvalidInput);
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| RuntimeError::InvalidInput))
        .collect()
}
