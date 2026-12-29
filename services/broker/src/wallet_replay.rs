//! The Broker journal prevents reuse of a wallet proof. Consuming the proof
//! alone authorizes neither a provider request nor disclosure of its result.
use super::*;
use pc_policy_core::wallet_rpc::{VerifiedWalletRpcLease, VerifiedWalletRpcRequest, hash_hex};
impl pc_policy_core::wallet_rpc::socket_authentication::WalletRpcReplayCustody for BrokerService {
    fn consume(
        &self,
        lease: &VerifiedWalletRpcLease,
        request: &VerifiedWalletRpcRequest,
        now_ms: u64,
    ) -> RuntimeResult<()> {
        self.consume_wallet_request(lease, request, now_ms)
    }
}
impl BrokerService {
    pub fn consume_wallet_request(
        &self,
        lease: &VerifiedWalletRpcLease,
        request: &VerifiedWalletRpcRequest,
        now_ms: u64,
    ) -> RuntimeResult<()> {
        let expires = lease
            .claims()
            .exp
            .checked_mul(1000)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if request.lease_id() != lease.claims().jti
            || request.token_digest() != lease.token_digest()
            || now_ms >= request.expires_at_ms()
            || now_ms >= expires
        {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut next = journal.state()?.clone();
        if next.target_id.as_deref() != Some(lease.claims().target_runtime_id.as_str()) {
            return Err(RuntimeError::TargetIdentity);
        }
        next.wallet_requests.retain(|_, expiry| *expiry > now_ms);
        let key = hash_hex(request.replay_key());
        if next.wallet_requests.contains_key(&key) {
            return Err(RuntimeError::Replay);
        }
        if next.wallet_requests.len() >= self.replay_capacity {
            return Err(RuntimeError::ReplayCapacity);
        }
        next.wallet_requests.insert(key, expires);
        journal.commit(next)
    }
}
