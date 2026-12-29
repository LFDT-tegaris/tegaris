//! Explicit lifecycle meaning is versioned; historical composition bytes and
//! their owner/role/binding interpretation are never rewritten.
use super::*;
use crate::visibility_policy::{VisibilitySelector, VisibilitySubject};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventCompositionKind { Upsert, Withdraw }

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventCompositionIdentity {
    pub runtime_binding_id: String,
    pub binding_revision: String,
    pub abi_digest: String,
    pub role_id: String,
}

pub(super) fn is_withdrawal(document: &PolicySemanticDocument) -> bool {
    document.schema_version == EVENT_LIFECYCLE_SEMANTIC_SCHEMA_VERSION
        && document.event_composition.as_ref().is_some_and(|composition| composition.kind == Some(EventCompositionKind::Withdraw))
}

pub(super) fn validate(document: &PolicySemanticDocument) -> Result<(), String> {
    let Some(composition) = &document.event_composition else {
        return if document.schema_version == EVENT_LIFECYCLE_SEMANTIC_SCHEMA_VERSION {
            Err("event lifecycle provenance required".into())
        } else { Ok(()) };
    };
    if !uuid_v7(&composition.owner_policy_id)
        || composition.predecessor.as_ref().is_some_and(|prior| !uuid_v7(&prior.generation_id)
            || !uuid_v7(&prior.policy_version_id) || !digest(&prior.generation_digest)) {
        return Err("event composition provenance rejected".into());
    }
    let owned: Vec<_> = document.visibility_policies.iter()
        .filter(|policy| policy.owner_policy_id.as_deref() == Some(&composition.owner_policy_id)).collect();
    if document.schema_version == ROLE_EVENT_SEMANTIC_SCHEMA_VERSION {
        return if composition.kind.is_none() && composition.identity.is_none()
            && composition.source_policy_version_id.is_none() && !owned.is_empty() {
            Ok(())
        } else { Err("historical event composition rejected".into()) };
    }
    if document.schema_version != EVENT_LIFECYCLE_SEMANTIC_SCHEMA_VERSION {
        return Err("event composition schema rejected".into());
    }
    let identity = composition.identity.as_ref().ok_or("event lifecycle identity required")?;
    if !uuid_v7(&identity.runtime_binding_id) || !digest(&identity.abi_digest)
        || !(VisibilitySubject::Role { role_id: identity.role_id.clone() }).validate()
        || !identity.binding_revision.parse::<u64>().is_ok_and(|revision| revision > 0 && revision.to_string() == identity.binding_revision) {
        return Err("event lifecycle identity rejected".into());
    }
    let rpc: Vec<_> = document.rpc_policies.iter().filter_map(|policy| policy.event_scope.as_ref())
        .filter(|scope| scope.owner_policy_id == composition.owner_policy_id).collect();
    match composition.kind {
        Some(EventCompositionKind::Upsert) if composition.source_policy_version_id.is_none() && !owned.is_empty()
            && rpc.len() == 1 && rpc[0].role_id == identity.role_id && rpc[0].runtime_binding_id == identity.runtime_binding_id
            && owned.iter().all(|policy| matches!((&policy.subject, &policy.selector),
                (VisibilitySubject::Role { role_id }, VisibilitySelector::Event { runtime_binding_id, binding_revision, abi_digest, .. })
                if role_id == &identity.role_id && runtime_binding_id == &identity.runtime_binding_id
                    && binding_revision == &identity.binding_revision && abi_digest == &identity.abi_digest)) => Ok(()),
        Some(EventCompositionKind::Withdraw) if owned.is_empty() && rpc.is_empty() && composition.predecessor.is_some()
            && composition.source_policy_version_id.as_deref().is_some_and(uuid_v7) => Ok(()),
        _ => Err("event lifecycle contribution rejected".into()),
    }
}
