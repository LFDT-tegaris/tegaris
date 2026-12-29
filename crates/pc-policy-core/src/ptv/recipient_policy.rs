use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use pc_runtime_types::ActorSubject as PtvSubject;
pub fn ptv_viewer_digest(viewers: &[PtvSubject]) -> pc_runtime_types::Digest {
    pc_runtime_types::Digest::of(crate::pc_cbor_1(&(
        "pc.policy.ptv.normalized-viewers.v1",
        viewers,
    )))
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvNamedSetReference {
    pub owner_participant_id: String,
    pub set_id: String,
    pub version: String,
    pub digest: String,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvRecipientPolicy {
    pub version: u8,
    pub required_roles: Vec<String>,
    pub blocked_subjects: Vec<PtvSubject>,
    pub maximum_additional_recipients: usize,
    #[serde(deserialize_with = "required_named_set")]
    pub named_set: Option<PtvNamedSetReference>,
}
fn required_named_set<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PtvNamedSetReference>, D::Error> {
    Option::deserialize(deserializer)
}
impl PtvRecipientPolicy {
    pub fn digest(&self) -> pc_runtime_types::Digest {
        pc_runtime_types::Digest::of(crate::pc_cbor_1(&(
            "pc.policy.ptv.recipient-policy.v1",
            self,
        )))
    }
    pub fn validate(&self, participant: &str) -> RuntimeResult<()> {
        if !matches!(self.version, 1 | 2)
            || self.required_roles.is_empty()
            || self.required_roles.len() > 64
            || self.required_roles.iter().collect::<BTreeSet<_>>().len()
                != self.required_roles.len()
            || self.required_roles.iter().any(|role| {
                !role
                    .strip_prefix("urn:openpc:role:")
                    .is_some_and(crate::semantics::uuid_v7)
            })
            || self.blocked_subjects.len() > 4096
            || self.blocked_subjects.iter().collect::<BTreeSet<_>>().len()
                != self.blocked_subjects.len()
            || self.maximum_additional_recipients > super::MAX_ADDITIONAL_VIEWERS
        {
            return Err(RuntimeError::InvalidInput);
        }
        for subject in &self.blocked_subjects {
            subject.validate()?;
        }
        if let Some(set) = &self.named_set {
            let revision = set
                .version
                .parse::<u64>()
                .map_err(|_| RuntimeError::InvalidInput)?;
            if set.owner_participant_id != participant
                || !crate::semantics::uuid_v7(&set.set_id)
                || revision == 0
                || revision.to_string() != set.version
                || !crate::semantics::digest(&set.digest)
            {
                return Err(RuntimeError::InvalidInput);
            }
        }
        Ok(())
    }
    /// Call only after the submission owner has authorized the sender.
    /// Version 1 additionally requires viewer eligibility for the sender.
    pub fn requires_viewer_scope(
        &self,
        subject: &PtvSubject,
        sender: &PtvSubject,
    ) -> RuntimeResult<bool> {
        if self.blocked_subjects.contains(subject) {
            return Err(RuntimeError::Denied);
        }
        Ok(self.version != 2 || subject != sender)
    }

    /// Policy-only intersection. The caller supplies current, source-verified
    /// roles/envelope scope and separately checks an exact selected Named Set.
    pub fn permits_eligible_subject(
        &self,
        subject: &PtvSubject,
        current_roles: &BTreeSet<String>,
    ) -> bool {
        !self.blocked_subjects.contains(subject)
            && self
                .required_roles
                .iter()
                .all(|role| current_roles.contains(role))
    }
}
