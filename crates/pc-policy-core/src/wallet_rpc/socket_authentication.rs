//! Opaque connection authentication, distinct from a short request proof. Every
//! command/record still needs current signed Identity and event authorization.
use super::{
    VerifiedWalletRpcLease, VerifiedWalletRpcRequest, websocket_upgrade::WalletRpcUpgradeIntent,
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use ring::rand::{SecureRandom, SystemRandom};

pub const MAX_WALLET_SOCKET_LIFETIME_MS: u64 = 60 * 60 * 1000;

/// The production implementation is the existing durable Broker nonce journal.
pub trait WalletRpcReplayCustody {
    fn consume(
        &self,
        lease: &VerifiedWalletRpcLease,
        request: &VerifiedWalletRpcRequest,
        now_ms: u64,
    ) -> RuntimeResult<()>;
}

/// No Deserialize/Serialize or public constructor fields: a caller's frame or
/// administrative cookie cannot assert that a connection was authenticated.
pub struct AuthenticatedWalletSocket {
    lease: VerifiedWalletRpcLease,
    socket_id: [u8; 32],
    upgrade_digest: [u8; 32],
    evidence_digest: [u8; 32],
    admitted_at_ms: u64,
    expires_at_ms: u64,
}

impl AuthenticatedWalletSocket {
    /// The caller first checks the installed current lease source. Admission
    /// consumes the fresh proof before publishing a usable connection handle.
    pub fn admit(
        lease: VerifiedWalletRpcLease,
        request: &VerifiedWalletRpcRequest,
        intent: &WalletRpcUpgradeIntent,
        maximum_lifetime_ms: u64,
        now_ms: u64,
        replay: &impl WalletRpcReplayCustody,
    ) -> RuntimeResult<Self> {
        let upgrade_digest = intent.digest()?;
        let lease_expires = lease
            .claims()
            .exp
            .checked_mul(1000)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if maximum_lifetime_ms == 0
            || maximum_lifetime_ms > MAX_WALLET_SOCKET_LIFETIME_MS
            || request.request_digest() != &upgrade_digest
            || request.lease_id() != lease.claims().jti
            || request.token_digest() != lease.token_digest()
            || now_ms >= request.expires_at_ms()
            || now_ms >= lease_expires
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let expires_at_ms = now_ms
            .checked_add(maximum_lifetime_ms)
            .ok_or(RuntimeError::InvalidAuthorization)?
            .min(lease_expires);
        let mut socket_id = [0; 32];
        SystemRandom::new()
            .fill(&mut socket_id)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        replay.consume(&lease, request, now_ms)?;
        Ok(Self {
            lease,
            socket_id,
            upgrade_digest,
            evidence_digest: *request.evidence_digest(),
            admitted_at_ms: now_ms,
            expires_at_ms,
        })
    }

    pub fn require_live(&self, now_ms: u64) -> RuntimeResult<()> {
        if now_ms < self.admitted_at_ms || now_ms >= self.expires_at_ms {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(())
    }
    pub fn lease(&self) -> &VerifiedWalletRpcLease {
        &self.lease
    }
    pub fn socket_id(&self) -> &[u8; 32] {
        &self.socket_id
    }
    pub fn upgrade_digest(&self) -> &[u8; 32] {
        &self.upgrade_digest
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}
