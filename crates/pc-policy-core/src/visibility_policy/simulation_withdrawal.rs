//! Historical event layout is prediction data, never a candidate contribution.
use super::*;
use crate::semantics::{
    EVENT_LIFECYCLE_SEMANTIC_SCHEMA_VERSION, EventCompositionKind, PolicySemanticDocument,
};

pub const EVENT_WITHDRAWAL_DENIAL: &str = "TYPED_EVENT_WITHDRAWAL_DENY";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawalSimulationSource {
    pub source_policy_version_id: String,
    pub document: PolicySemanticDocument,
    pub canonical_abi_bytes: Vec<u8>,
}

impl WithdrawalSimulationSource {
    pub(super) fn selected<'a>(
        &'a self,
        candidate: &PolicySemanticDocument,
        id: &str,
    ) -> Result<(&'a VisibilityPolicy, serde_json::Value), String> {
        candidate.validate()?;
        self.document.validate()?;
        let composition = candidate
            .event_composition
            .as_ref()
            .ok_or("withdrawal provenance required")?;
        let identity = composition
            .identity
            .as_ref()
            .ok_or("withdrawal identity required")?;
        if candidate.schema_version != EVENT_LIFECYCLE_SEMANTIC_SCHEMA_VERSION
            || composition.kind != Some(EventCompositionKind::Withdraw)
            || composition.source_policy_version_id.as_deref()
                != Some(&self.source_policy_version_id)
            || self.document.participant_id != candidate.participant_id
            || self.document.privacy_domain_id != candidate.privacy_domain_id
            || self
                .document
                .event_composition
                .as_ref()
                .map(|c| &c.owner_policy_id)
                != Some(&composition.owner_policy_id)
        {
            return Err("withdrawal source relationship rejected".into());
        }
        let owned: Vec<_> = self
            .document
            .visibility_policies
            .iter()
            .filter(|p| p.owner_policy_id.as_deref() == Some(&composition.owner_policy_id))
            .collect();
        if owned.is_empty() || owned.iter().any(|p| !matches!((&p.subject, &p.selector),
            (VisibilitySubject::Role { role_id }, VisibilitySelector::Event { runtime_binding_id, binding_revision, abi_digest, .. })
            if role_id == &identity.role_id && runtime_binding_id == &identity.runtime_binding_id
                && binding_revision == &identity.binding_revision && abi_digest == &identity.abi_digest)) {
            return Err("withdrawal historical identity rejected".into());
        }
        let selected = owned
            .into_iter()
            .find(|p| p.policy_id == id)
            .ok_or("withdrawal event unavailable")?;
        if format!(
            "sha256:{}",
            pc_runtime_types::Digest::of(&self.canonical_abi_bytes).as_str()
        ) != identity.abi_digest
        {
            return Err("withdrawal ABI digest rejected".into());
        }
        let abi = crate::identity_source::canonical_json(&self.canonical_abi_bytes)
            .map_err(|_| "withdrawal ABI encoding rejected")?;
        if !abi.is_array() {
            return Err("withdrawal ABI layout rejected".into());
        }
        Ok((selected, abi))
    }
}
