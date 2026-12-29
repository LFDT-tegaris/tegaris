//! Dedicated wallet authentication remains distinct from workload assertions.
//! Current signed Identity source and replay custody belong to the local owner;
//! PDS independently verifies issuer and exact-request wallet possession.
use crate::{IdentityAssertionBindings, IdentityAssertionVerifier, LocalDecisionState};
use pc_policy_core::{
    identity_context::RuntimeIdentityContext,
    wallet_rpc::{VerifiedWalletRpcLease, WalletRpcRequestProof, verify_wallet_rpc_request},
};
use pc_runtime_types::{ActorSubject, RuntimeError, RuntimeResult};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct WalletRpcRequestEvidence {
    pub lease_token: String,
    pub proof: WalletRpcRequestProof,
}
impl std::fmt::Debug for WalletRpcRequestEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalletRpcRequestEvidence([redacted])")
    }
}

/// Derived only from the installed, complete signed Human identity projection
/// and its successfully verified exact-request wallet proof.
#[derive(Clone, Debug, Serialize)]
pub struct HumanWalletIdentityBindings {
    pub identity_subject_id: String,
    pub principal_id: String,
    pub principal_epoch: u64,
    pub participant_epoch: u64,
    pub assurance_profile_digest: [u8; 32],
    pub authority_vector_digest: [u8; 32],
    pub token_digest: [u8; 32],
    pub authentication_evidence_digest: [u8; 32],
}
#[derive(Clone, Debug, Serialize)]
#[serde(
    tag = "kind",
    content = "bindings",
    rename_all = "SCREAMING_SNAKE_CASE"
)]
pub enum ActorIdentityBindings {
    Workload(IdentityAssertionBindings),
    HumanWallet(HumanWalletIdentityBindings),
}
impl ActorIdentityBindings {
    pub fn authority_vector_digest(&self) -> &[u8; 32] {
        match self {
            Self::Workload(value) => &value.authority_vector_digest,
            Self::HumanWallet(value) => &value.authority_vector_digest,
        }
    }
    pub fn workload(&self) -> RuntimeResult<&IdentityAssertionBindings> {
        match self {
            Self::Workload(value) => Ok(value),
            Self::HumanWallet(_) => Err(RuntimeError::InvalidAuthorization),
        }
    }
}
/// Actual request bytes and bounds from the installed authentication profile,
/// supplied by the request-local owner rather than by an HTTP caller.
pub struct WalletRequestContext {
    pub external_request_digest: [u8; 32],
    pub maximum_proof_ms: u64,
}

impl IdentityAssertionVerifier {
    /// A socket was admitted using a fresh exact-upgrade proof and durable
    /// replay custody. Subsequent decisions bind that opaque connection while
    /// independently checking the current owner projection and signed lease.
    pub(crate) fn verify_human_wallet_socket(
        &self,
        socket: &pc_policy_core::wallet_rpc::socket_authentication::AuthenticatedWalletSocket,
        state: &LocalDecisionState,
        expected: &HumanWalletIdentityBindings,
        now_ms: u64,
    ) -> RuntimeResult<u64> {
        socket.require_live(now_ms)?;
        let authorization = state.authorization.facts();
        let scope = &state.bindings;
        let claims = socket.lease().claims();
        if !matches!(&authorization.actor_subject, Some(ActorSubject::Human { identity_subject_id }) if identity_subject_id == &expected.identity_subject_id)
            || !authorization.workload_id.is_empty()
            || !scope.workload_id.is_empty()
            || claims.sub != expected.identity_subject_id
            || claims.principal_id != expected.principal_id
            || authorization.actor_principal_id != expected.principal_id
            || claims.principal_epoch != expected.principal_epoch.to_string()
            || claims.participant_epoch != expected.participant_epoch.to_string()
            || claims.participant_id != scope.participant_id
            || claims.privacy_domain_id != scope.privacy_domain_id
            || claims.target_runtime_id != scope.target_id
            || socket.lease().token_digest() != &expected.token_digest
            || socket.evidence_digest() != &expected.authentication_evidence_digest
            || expected.assurance_profile_digest
                != pc_policy_core::identity_profiles::r1_profile_digest(
                    true,
                    socket.lease().issuer_key_id(),
                )
            || expected.authority_vector_digest == [0; 32]
            || !self
                .wallet_keys
                .iter()
                .any(|key| key.key_id() == socket.lease().issuer_key_id())
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(socket.expires_at_ms())
    }
    pub fn verify_wallet_rpc_lease(
        &self,
        token: &str,
        context: &RuntimeIdentityContext,
        now_ms: u64,
    ) -> RuntimeResult<VerifiedWalletRpcLease> {
        self.wallet_keys
            .iter()
            .find_map(|key| key.verify(token, context, now_ms).ok())
            .ok_or(RuntimeError::InvalidAuthorization)
    }
    pub(crate) fn verify_human_wallet_request(
        &self,
        evidence: &WalletRpcRequestEvidence,
        state: &LocalDecisionState,
        expected: &HumanWalletIdentityBindings,
        request: &WalletRequestContext,
        now_ms: u64,
    ) -> RuntimeResult<u64> {
        let authorization = state.authorization.facts();
        let scope = &state.bindings;
        let context = RuntimeIdentityContext {
            participant_id: scope.participant_id.clone(),
            privacy_domain_id: scope.privacy_domain_id.clone(),
            target_runtime_id: scope.target_id.clone(),
        };
        let lease = self.verify_wallet_rpc_lease(&evidence.lease_token, &context, now_ms)?;
        let claims = lease.claims();
        let verified = verify_wallet_rpc_request(
            &evidence.proof,
            &lease,
            &request.external_request_digest,
            now_ms,
            request.maximum_proof_ms,
        )?;
        if !matches!(&authorization.actor_subject,Some(ActorSubject::Human{identity_subject_id}) if identity_subject_id==&expected.identity_subject_id)
            || !authorization.workload_id.is_empty()
            || !scope.workload_id.is_empty()
            || claims.sub != expected.identity_subject_id
            || claims.principal_id != expected.principal_id
            || authorization.actor_principal_id != expected.principal_id
            || claims.principal_epoch != expected.principal_epoch.to_string()
            || claims.participant_epoch != expected.participant_epoch.to_string()
            || lease.token_digest() != &expected.token_digest
            || verified.evidence_digest() != &expected.authentication_evidence_digest
            || expected.assurance_profile_digest
                != pc_policy_core::identity_profiles::r1_profile_digest(true, lease.issuer_key_id())
            || expected.authority_vector_digest == [0; 32]
            || request.maximum_proof_ms == 0
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(verified.expires_at_ms())
    }
}
