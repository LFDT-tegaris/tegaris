//! EIP-191 personal-sign recovery for purpose-bound wallet authentication.
//! Recovering an address supplies no membership, lease or RPC permission.
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use sha2::Sha256;
use sha3::{Digest as _, Keccak256};

/// Only successful lease-bound signature verification can construct this. The
/// request owner separately checks current signed lease state and consumes its
/// replay identity before producing an effect or releasing a response.
pub struct VerifiedWalletRpcRequest {
    lease_id: String,
    request_digest: [u8; 32],
    token_digest: [u8; 32],
    evidence_digest: [u8; 32],
    replay_key: [u8; 32],
    expires_at_ms: u64,
}
impl VerifiedWalletRpcRequest {
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
    pub fn replay_key(&self) -> &[u8; 32] {
        &self.replay_key
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

/// Does not consume replay state; ingress must retain the verified nonce under
/// its existing durable request custody before any execution or disclosure.
pub fn verify_wallet_rpc_request(
    proof: &super::WalletRpcRequestProof,
    lease: &super::VerifiedWalletRpcLease,
    request_digest: &[u8; 32],
    now_ms: u64,
    maximum_age_ms: u64,
) -> RuntimeResult<VerifiedWalletRpcRequest> {
    let message = proof.message(lease, request_digest, now_ms, maximum_age_ms)?;
    let raw = proof
        .signature
        .strip_prefix("0x")
        .filter(|value| {
            value.len() == 130
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(RuntimeError::InvalidAuthorization)?;
    let mut signature = [0u8; 65];
    for (index, byte) in signature.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
    }
    if recover_personal_sign(&message, &signature)?
        != super::wallet_address(&lease.claims().wallet_address)?
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(VerifiedWalletRpcRequest {
        lease_id: proof.lease_id.clone(),
        request_digest: *request_digest,
        token_digest: *lease.token_digest(),
        evidence_digest: Sha256::digest(crate::pc_cbor_1(proof)).into(),
        replay_key: Sha256::digest(crate::pc_cbor_1(&(
            super::WALLET_RPC_REQUEST_PURPOSE,
            &proof.lease_id,
            &proof.nonce,
        )))
        .into(),
        expires_at_ms: super::positive_u64(&proof.expires_at_ms)?,
    })
}

pub fn recover_personal_sign(message: &str, signature: &[u8; 65]) -> RuntimeResult<[u8; 20]> {
    if message.is_empty() || message.len() > 16_384 {
        return Err(RuntimeError::InvalidInput);
    }
    let parity = match signature[64] {
        value @ 0..=1 => value,
        value @ 27..=28 => value - 27,
        _ => return Err(RuntimeError::InvalidAuthorization),
    };
    let signature =
        Signature::from_slice(&signature[..64]).map_err(|_| RuntimeError::InvalidAuthorization)?;
    if signature.normalize_s() != signature {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let mut digest = Keccak256::new();
    digest.update(b"\x19Ethereum Signed Message:\n");
    digest.update(message.len().to_string().as_bytes());
    digest.update(message.as_bytes());
    let key = VerifyingKey::recover_from_prehash(
        &digest.finalize(),
        &signature,
        RecoveryId::try_from(parity).map_err(|_| RuntimeError::InvalidAuthorization)?,
    )
    .map_err(|_| RuntimeError::InvalidAuthorization)?;
    let point = key.to_sec1_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    hash[12..]
        .try_into()
        .map_err(|_| RuntimeError::InvalidAuthorization)
}
