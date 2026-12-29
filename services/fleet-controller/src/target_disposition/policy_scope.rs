//! Policy applicability is separate from target transport and Fact producer
//! authentication. A Participant policy never acquires a synthetic workload.
use super::*;
use pc_policy_core::invocation::{
    InvocationActorScope, active_invocation_participant_scope, active_invocation_workload,
};
use serde_json::Value;

pub enum PolicyActorScope {
    Workload(String),
    Participant(InvocationActorScope),
}
impl PolicyActorScope {
    pub(super) fn from_configuration(
        bytes: &[u8],
        digest: &Digest,
        participant: &str,
        privacy: &str,
    ) -> Result<Self> {
        match active_invocation_participant_scope(bytes, digest, participant, privacy)
            .map_err(|_| unavailable())?
        {
            Some(scope) => Ok(Self::Participant(scope)),
            None => Ok(Self::Workload(
                active_invocation_workload(bytes, digest, participant, privacy)
                    .map_err(|_| unavailable())?,
            )),
        }
    }
    pub fn workload_id(&self) -> Option<&str> {
        match self {
            Self::Workload(value) => Some(value),
            Self::Participant(_) => None,
        }
    }
    pub(super) fn bind_proof(&self, proof: &mut Value) -> Result<()> {
        let object = proof.as_object_mut().ok_or_else(unavailable)?;
        object.remove("workloadId");
        object.remove("actorScope");
        match self {
            Self::Workload(workload) => {
                object.insert("workloadId".into(), Value::String(workload.clone()));
            }
            Self::Participant(scope) => {
                object.insert(
                    "actorScope".into(),
                    serde_json::to_value(scope).map_err(|_| unavailable())?,
                );
            }
        }
        Ok(())
    }
    pub(super) fn matches_proof(&self, proof: &Value) -> bool {
        match self {
            Self::Workload(workload) => {
                proof.get("actorScope").is_none()
                    && proof.get("workloadId").and_then(Value::as_str) == Some(workload)
            }
            Self::Participant(scope) => {
                proof.get("workloadId").is_none()
                    && serde_json::to_value(scope)
                        .is_ok_and(|scope| proof.get("actorScope") == Some(&scope))
            }
        }
    }
}
