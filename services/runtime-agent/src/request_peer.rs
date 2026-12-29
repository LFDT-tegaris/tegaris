//! Closed transport identity. Human credentials contain a verified issuer lease;
//! current signed source, exact body proof and durable replay are still required.
use crate::WorkloadPeer;
use base64ct::{Base64UrlUnpadded, Encoding};
use openpc_pds::{IdentityAssertionVerifier, WalletRpcRequestEvidence};
use pc_policy_core::{
    identity_context::RuntimeIdentityContext, wallet_rpc::VerifiedWalletRpcLease,
};
use pc_runtime_types::{ActorSubject, RuntimeError, RuntimeResult};
use std::sync::Arc;

pub(crate) use pc_policy_core::wallet_rpc::WALLET_RPC_PROOF_HEADER as WALLET_PROOF_HEADER;
pub(crate) struct HumanRequestPeer {
    pub lease: VerifiedWalletRpcLease,
    pub evidence: WalletRpcRequestEvidence,
}
impl HumanRequestPeer {
    pub fn verify(
        headers: &[(String, Vec<u8>)],
        verifier: &IdentityAssertionVerifier,
        context: &RuntimeIdentityContext,
        now: u64,
    ) -> RuntimeResult<Self> {
        let one = |name: &str| -> RuntimeResult<&str> {
            let mut values = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
            let (_, value) = values.next().ok_or(RuntimeError::InvalidAuthorization)?;
            if values.next().is_some() {
                return Err(RuntimeError::InvalidAuthorization);
            }
            std::str::from_utf8(value).map_err(|_| RuntimeError::InvalidAuthorization)
        };
        if headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("x-forwarded-client-cert"))
        {
            return Err(RuntimeError::TargetIdentity);
        }
        let token = one("authorization")?
            .strip_prefix("Bearer ")
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let encoded = one(WALLET_PROOF_HEADER)?;
        if encoded.is_empty() || encoded.len() > 8192 {
            return Err(RuntimeError::InvalidInput);
        }
        let bytes =
            Base64UrlUnpadded::decode_vec(encoded).map_err(|_| RuntimeError::InvalidInput)?;
        if Base64UrlUnpadded::encode_string(&bytes) != encoded {
            return Err(RuntimeError::InvalidInput);
        }
        let proof = serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidInput)?;
        let lease = verifier.verify_wallet_rpc_lease(token, context, now)?;
        Ok(Self {
            lease,
            evidence: WalletRpcRequestEvidence {
                lease_token: token.into(),
                proof,
            },
        })
    }
}
#[derive(Clone)]
pub(crate) enum RequestPeer {
    Workload(WorkloadPeer),
    Human(Arc<HumanRequestPeer>),
    Socket(Arc<pc_policy_core::wallet_rpc::socket_authentication::AuthenticatedWalletSocket>),
}
impl RequestPeer {
    pub fn participant_id(&self) -> &str {
        match self {
            Self::Workload(p) => p.participant_id(),
            Self::Human(p) => &p.lease.claims().participant_id,
            Self::Socket(p) => &p.lease().claims().participant_id,
        }
    }
    /// Empty only for the explicitly typed Human branch; never a workload identity.
    pub fn workload_id(&self) -> &str {
        match self {
            Self::Workload(p) => p.workload_id(),
            Self::Human(_) | Self::Socket(_) => "",
        }
    }
    pub fn subject(&self) -> ActorSubject {
        match self {
            Self::Workload(p) => ActorSubject::Workload {
                workload_id: p.workload_id().into(),
            },
            Self::Human(p) => ActorSubject::Human {
                identity_subject_id: p.lease.claims().sub.clone(),
            },
            Self::Socket(p) => ActorSubject::Human {
                identity_subject_id: p.lease().claims().sub.clone(),
            },
        }
    }
    pub fn workload(&self) -> RuntimeResult<&WorkloadPeer> {
        match self {
            Self::Workload(p) => Ok(p),
            Self::Human(_) | Self::Socket(_) => Err(RuntimeError::TargetIdentity),
        }
    }
    pub fn human(&self) -> Option<&HumanRequestPeer> {
        match self {
            Self::Human(p) => Some(p),
            Self::Workload(_) | Self::Socket(_) => None,
        }
    }
    pub fn socket(
        &self,
    ) -> Option<&Arc<pc_policy_core::wallet_rpc::socket_authentication::AuthenticatedWalletSocket>>
    {
        match self {
            Self::Socket(socket) => Some(socket),
            _ => None,
        }
    }
}
