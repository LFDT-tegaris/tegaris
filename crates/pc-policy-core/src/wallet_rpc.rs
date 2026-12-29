//! Dedicated human wallet RPC authentication. Verification proves only issuer,
//! possession-bound credential and context, never permission to invoke or read.
use crate::{
    identity_context::RuntimeIdentityContext, identity_runtime_cose::IdentityRuntimeVerifier,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
mod personal_sign;
pub mod socket_authentication;
pub mod websocket_upgrade;
pub use personal_sign::{
    VerifiedWalletRpcRequest, recover_personal_sign, verify_wallet_rpc_request,
};

pub const WALLET_RPC_ISSUER: &str = "urn:openpc:identity:wallet-rpc:v1";
pub const WALLET_RPC_TOKEN_TYPE: &str = "openpc-wallet-rpc-lease+jwt";
pub const WALLET_RPC_REQUEST_PURPOSE: &str = "pc.identity.rpc-wallet-request.v1";
pub const WALLET_RPC_PROOF_HEADER: &str = "x-openpc-wallet-proof";
pub const WALLET_RPC_AUTHENTICATION_PURPOSE: &str = "pc.identity.rpc-wallet-proof.v1";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletRpcLeaseClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: u64,
    pub exp: u64,
    pub version: u8,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub principal_id: String,
    pub principal_epoch: String,
    pub participant_epoch: String,
    pub target_runtime_id: String,
    pub wallet_binding_id: String,
    pub wallet_epoch: String,
    pub chain_id: String,
    pub wallet_address: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
}
pub struct WalletRpcLeaseVerifier {
    point: Vec<u8>,
    key_id: String,
}
#[derive(Clone)]
pub struct VerifiedWalletRpcLease {
    claims: WalletRpcLeaseClaims,
    token_digest: [u8; 32],
    issuer_key_id: String,
}
impl VerifiedWalletRpcLease {
    pub fn claims(&self) -> &WalletRpcLeaseClaims {
        &self.claims
    }
    pub fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
    }
    pub fn issuer_key_id(&self) -> &str {
        &self.issuer_key_id
    }

    /// Input must come from the installed, signature-verified Human authority
    /// source. A matching public object supplied by a caller confers no trust.
    pub fn assert_current_source(&self, value: &serde_json::Value) -> RuntimeResult<()> {
        let source: WalletRpcLeaseSource = serde_json::from_value(value.clone())
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        let c = &self.claims;
        if source.lease_id != c.jti
            || source.participant_id != c.participant_id
            || source.privacy_domain_id != c.privacy_domain_id
            || source.principal_id != c.principal_id
            || source.identity_subject_id != c.sub
            || source.principal_epoch != c.principal_epoch
            || source.participant_epoch != c.participant_epoch
            || source.target_runtime_id != c.target_runtime_id
            || source.wallet_binding_id != c.wallet_binding_id
            || source.wallet_epoch != c.wallet_epoch
            || source.chain_id != c.chain_id
            || source.wallet_address != c.wallet_address
            || source.audience != c.aud
            || source.token_digest != hash_hex(&self.token_digest)
            || source.issued_at_ms != (c.iat * 1000).to_string()
            || source.expires_at_ms != (c.exp * 1000).to_string()
            || source.state != "ACTIVE"
            || source.lease_epoch != "1"
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletRpcLeaseSource {
    lease_id: String,
    participant_id: String,
    privacy_domain_id: String,
    principal_id: String,
    identity_subject_id: String,
    principal_epoch: String,
    participant_epoch: String,
    target_runtime_id: String,
    wallet_binding_id: String,
    wallet_epoch: String,
    chain_id: String,
    wallet_address: String,
    audience: String,
    token_digest: String,
    issued_at_ms: String,
    expires_at_ms: String,
    state: String,
    lease_epoch: String,
}
pub fn wallet_rpc_audience(target: &str) -> RuntimeResult<String> {
    if !crate::semantics::uuid_v7(target) {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(format!("urn:openpc:rpc-proxy:{target}"))
}
pub fn positive_u64(value: &str) -> RuntimeResult<u64> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| RuntimeError::InvalidInput)?;
    if parsed == 0 || parsed.to_string() != value {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(parsed)
}
pub fn wallet_address(value: &str) -> RuntimeResult<[u8; 20]> {
    let value = value
        .strip_prefix("0x")
        .filter(|value| {
            value.len() == 40
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(RuntimeError::InvalidInput)?;
    let mut bytes = [0u8; 20];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| RuntimeError::InvalidInput)?;
    }
    Ok(bytes)
}
fn segment(value: &str) -> RuntimeResult<Vec<u8>> {
    let bytes =
        Base64UrlUnpadded::decode_vec(value).map_err(|_| RuntimeError::InvalidAuthorization)?;
    if Base64UrlUnpadded::encode_string(&bytes) != value {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(bytes)
}
impl WalletRpcLeaseVerifier {
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn from_spki_der(spki: &[u8]) -> RuntimeResult<Self> {
        let key = IdentityRuntimeVerifier::from_spki_der(spki)?;
        Ok(Self {
            point: key.public_key_bytes().to_vec(),
            key_id: format!(
                "sha256:{}",
                Sha256::digest(spki)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
        })
    }
    pub fn verify(
        &self,
        token: &str,
        context: &RuntimeIdentityContext,
        now_ms: u64,
    ) -> RuntimeResult<VerifiedWalletRpcLease> {
        if token.len() > 8192 || token.is_empty() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let parts = token.split('.').collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let header: Header = serde_json::from_slice(&segment(parts[0])?)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        if header.alg != "ES256" || header.typ != WALLET_RPC_TOKEN_TYPE || header.kid != self.key_id
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let signature = segment(parts[2])?;
        if signature.len() != 64 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.point)
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        let claims: WalletRpcLeaseClaims = serde_json::from_slice(&segment(parts[1])?)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        for id in [
            &claims.sub,
            &claims.jti,
            &claims.participant_id,
            &claims.privacy_domain_id,
            &claims.principal_id,
            &claims.target_runtime_id,
            &claims.wallet_binding_id,
        ] {
            if !crate::semantics::uuid_v7(id) {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
        for epoch in [
            &claims.principal_epoch,
            &claims.participant_epoch,
            &claims.wallet_epoch,
            &claims.chain_id,
        ] {
            positive_u64(epoch)?;
        }
        wallet_address(&claims.wallet_address)?;
        let issued = claims
            .iat
            .checked_mul(1000)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let expires = claims
            .exp
            .checked_mul(1000)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if claims.iss != WALLET_RPC_ISSUER
            || claims.version != 1
            || claims.aud != wallet_rpc_audience(&context.target_runtime_id)?
            || claims.participant_id != context.participant_id
            || claims.privacy_domain_id != context.privacy_domain_id
            || claims.target_runtime_id != context.target_runtime_id
            || claims.iat == 0
            || claims.exp <= claims.iat
            || claims.exp > u64::MAX / 1_000_000_000
            || issued > now_ms
            || now_ms >= expires
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(VerifiedWalletRpcLease {
            claims,
            token_digest: Sha256::digest(token.as_bytes()).into(),
            issuer_key_id: self.key_id.clone(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletRpcRequestProof {
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub target_runtime_id: String,
    pub lease_id: String,
    pub audience: String,
    pub lease_digest: String,
    pub request_digest: String,
    pub nonce: String,
    pub issued_at_ms: String,
    pub expires_at_ms: String,
    pub signature: String,
}
pub fn hash_hex(value: &[u8; 32]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}
fn raw_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl WalletRpcRequestProof {
    /// Validate exact request/lease/context/time before signature recovery. The
    /// returned message is still insufficient until nonce custody consumes it.
    pub fn message(
        &self,
        lease: &VerifiedWalletRpcLease,
        request_digest: &[u8; 32],
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> RuntimeResult<String> {
        let c = lease.claims();
        let issued = positive_u64(&self.issued_at_ms)?;
        let expires = positive_u64(&self.expires_at_ms)?;
        if self.participant_id != c.participant_id
            || self.privacy_domain_id != c.privacy_domain_id
            || self.target_runtime_id != c.target_runtime_id
            || self.lease_id != c.jti
            || self.audience != c.aud
            || self.lease_digest != hash_hex(lease.token_digest())
            || self.request_digest != hash_hex(request_digest)
            || !raw_digest(&self.nonce)
            || issued > now_ms
            || now_ms >= expires
            || expires <= issued
            || maximum_age_ms == 0
            || expires - issued > maximum_age_ms
            || expires > c.exp * 1000
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let fields = vec![
            WALLET_RPC_REQUEST_PURPOSE,
            &self.lease_id,
            &self.lease_digest,
            &self.audience,
            &self.participant_id,
            &self.privacy_domain_id,
            &self.target_runtime_id,
            &self.request_digest,
            &self.nonce,
            &self.issued_at_ms,
            &self.expires_at_ms,
        ];
        let encoded = crate::pc_cbor_1(&fields);
        Ok(format!(
            "OpenPC wallet RPC request v1\n{}",
            encoded
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ))
    }
}
