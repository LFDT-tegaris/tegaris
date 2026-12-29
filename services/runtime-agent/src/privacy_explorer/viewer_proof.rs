use super::read_request::PROOF_BYTES;
use base64ct::{Base64UrlUnpadded, Encoding};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use std::num::NonZeroU64;
use uuid::Uuid;

const PROOF_ALGORITHM: &str = "EdDSA";
const PROOF_TYPE: &str = "openpc-explorer-viewer+jwt";
pub const EXPLORER_REGISTRATION_VERSION: u16 = 3;
pub const PROOF_OPERATION: &str = "explorer-read.v3";
const PROOF_LIFETIME_SECONDS: u64 = 45;
const MAXIMUM_FUTURE_SECONDS: u64 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExplorerProofError {
    Invalid,
    WrongPeer,
    Expired,
}

type Result<T> = std::result::Result<T, ExplorerProofError>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    #[serde(rename = "x5t#S256")]
    leaf_fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    azp: String,
    sub: String,
    principal_id: String,
    participant_id: String,
    privacy_domain_id: String,
    scope_id: String,
    chain_id: String,
    operation: String,
    explorer_binding: String,
    sid: String,
    jti: String,
    iat: u64,
    exp: u64,
    cnf: Confirmation,
}

pub struct ViewerProofTrust<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub client_id: &'a str,
    pub scope_id: &'a str,
    pub chain_id: NonZeroU64,
    pub key_id: &'a str,
    pub public_key: &'a [u8; 32],
    pub core_peer: &'a str,
    pub core_leaf_fingerprint: &'a [u8; 32],
}

/// The transport owner supplies these values from the authenticated leaf.
pub struct AuthenticatedCoreLeaf<'a> {
    pub peer: &'a str,
    pub fingerprint: &'a [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
pub struct ExplorerViewer {
    pub human_id: Uuid,
    pub principal_id: Uuid,
    pub participant_id: Uuid,
    pub privacy_domain_id: Uuid,
    pub authorization_id: Uuid,
    pub proof_id: Uuid,
    pub installation_binding: [u8; 32],
    pub expires_at: u64,
}

impl ExplorerViewer {
    /// First verify current scope, target, membership and wallet. Only an
    /// expired proof for that verified context permits proof recovery.
    pub fn check_expiry(&self, now: u64) -> Result<()> {
        if self.expires_at <= now {
            return Err(ExplorerProofError::Expired);
        }
        Ok(())
    }
}

fn public_uuid(value: &str) -> Result<Uuid> {
    let id = Uuid::parse_str(value).map_err(|_| ExplorerProofError::Invalid)?;
    if id.hyphenated().to_string() != value {
        return Err(ExplorerProofError::Invalid);
    }
    Ok(id)
}

fn decode(value: &str) -> Result<Vec<u8>> {
    let bytes = Base64UrlUnpadded::decode_vec(value).map_err(|_| ExplorerProofError::Invalid)?;
    if Base64UrlUnpadded::encode_string(&bytes) != value {
        return Err(ExplorerProofError::Invalid);
    }
    Ok(bytes)
}

pub(super) fn decode_base64_32(value: &str) -> Result<[u8; 32]> {
    decode(value)?
        .try_into()
        .map_err(|_| ExplorerProofError::Invalid)
}

/// The registration is already approved by the deployment owner. Verify only
/// Identity's signed assertion and Core's leaf here. The serving owner checks
/// current installation, target and per-read permissions separately.
pub fn verify_viewer_proof(
    trust: &ViewerProofTrust<'_>,
    leaf: &AuthenticatedCoreLeaf<'_>,
    proof: &str,
    now: u64,
) -> Result<ExplorerViewer> {
    if leaf.peer != trust.core_peer || leaf.fingerprint != trust.core_leaf_fingerprint {
        return Err(ExplorerProofError::WrongPeer);
    }
    if proof.len() > PROOF_BYTES {
        return Err(ExplorerProofError::Invalid);
    }
    let (body, signature) = proof.rsplit_once('.').ok_or(ExplorerProofError::Invalid)?;
    let (header, claims) = body.split_once('.').ok_or(ExplorerProofError::Invalid)?;
    let header: ProtectedHeader =
        serde_json::from_slice(&decode(header)?).map_err(|_| ExplorerProofError::Invalid)?;
    if header.alg != PROOF_ALGORITHM || header.typ != PROOF_TYPE || header.kid != trust.key_id {
        return Err(ExplorerProofError::Invalid);
    }
    UnparsedPublicKey::new(&ED25519, trust.public_key)
        .verify(body.as_bytes(), &decode(signature)?)
        .map_err(|_| ExplorerProofError::Invalid)?;
    let claims: Claims =
        serde_json::from_slice(&decode(claims)?).map_err(|_| ExplorerProofError::Invalid)?;
    if claims.iss != trust.issuer
        || claims.aud != trust.audience
        || claims.azp != trust.client_id
        || claims.scope_id != trust.scope_id
        || claims.chain_id != trust.chain_id.to_string()
        || claims.operation != PROOF_OPERATION
        || claims.iat == 0
        || claims.iat > now.saturating_add(MAXIMUM_FUTURE_SECONDS)
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > PROOF_LIFETIME_SECONDS
        || &decode_base64_32(&claims.cnf.leaf_fingerprint)? != leaf.fingerprint
    {
        return Err(ExplorerProofError::Invalid);
    }
    Ok(ExplorerViewer {
        human_id: public_uuid(&claims.sub)?,
        principal_id: public_uuid(&claims.principal_id)?,
        participant_id: public_uuid(&claims.participant_id)?,
        privacy_domain_id: public_uuid(&claims.privacy_domain_id)?,
        authorization_id: public_uuid(&claims.sid)?,
        proof_id: public_uuid(&claims.jti)?,
        installation_binding: decode_base64_32(&claims.explorer_binding)?,
        expires_at: claims.exp,
    })
}
