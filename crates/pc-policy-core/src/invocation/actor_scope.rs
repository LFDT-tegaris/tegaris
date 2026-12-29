//! Policy applicability is separate from the authenticated actor. Participant
//! scope permits matching real humans/workloads under their own current grants;
//! it is not a wildcard role, credential or administrative permission.
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

pub const PARTICIPANT_EMPTY_CONFIGURATION_SCHEMA: &str = "1.2";

/// Only the new explicitly scoped, empty-grant configuration uses this version.
/// It carries applicability, never a resource, method grant or invented user.
pub(super) fn validate_empty_participant_configuration(
    configuration: &super::ActiveInvocationConfigurationV1,
) -> RuntimeResult<bool> {
    match (&configuration.participant_scope, configuration.schema_version.as_str()) {
        (None, "1.0") => Ok(false),
        (Some(scope), PARTICIPANT_EMPTY_CONFIGURATION_SCHEMA) if configuration.workload_scope.is_none()
            && configuration.assets.is_empty() && configuration.deployment_policies.is_empty()
            && configuration.visibility_resources.is_empty() => {
            let InvocationActorScope::Participant { participant_id, privacy_domain_id } = scope;
            scope.validate_context(participant_id, privacy_domain_id)?;
            Ok(true)
        },
        _ => Err(RuntimeError::InvalidInput),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum InvocationActorScope {
    #[serde(rename_all = "camelCase")]
    Participant {
        participant_id: String,
        privacy_domain_id: String,
    },
}
impl InvocationActorScope {
    pub fn validate_context(&self, participant: &str, privacy: &str) -> RuntimeResult<()> {
        match self {
            Self::Participant {
                participant_id,
                privacy_domain_id,
            } if participant_id == participant
                && privacy_domain_id == privacy
                && crate::semantics::uuid_v7(participant_id)
                && crate::semantics::uuid_v7(privacy_domain_id) =>
            {
                Ok(())
            }
            _ => Err(RuntimeError::InvalidAuthorization),
        }
    }
}

/// An event-only bundle has no method asset from which to recover Participant
/// applicability. Its admitted event resources supply that exact context. This
/// is configuration scope only; current identity, roles and policy still decide
/// every release. Workload/indexer/deployment configurations keep their owners.
pub(super) fn event_configuration_scope(
    configuration: &super::ActiveInvocationConfigurationV1,
    participant: &str,
    privacy: &str,
) -> RuntimeResult<Option<InvocationActorScope>> {
    if !configuration.assets.is_empty()
        || configuration.workload_scope.is_some()
        || !configuration.deployment_policies.is_empty()
        || configuration.visibility_resources.is_empty()
        || configuration.resource_artifacts.iter().any(|artifact| {
            artifact.artifact_kind != super::ConfigurationArtifactKind::ProviderProfile
        })
        || configuration.visibility_resources.iter().any(|resource| {
            !matches!(
                resource.selector,
                crate::visibility_policy::VisibilitySelector::Event { .. }
            )
        })
    {
        return Ok(None);
    }
    let scope = InvocationActorScope::Participant {
        participant_id: participant.into(),
        privacy_domain_id: privacy.into(),
    };
    scope.validate_context(participant, privacy)?;
    for resource in &configuration.visibility_resources {
        if resource.participant_id != participant || resource.privacy_domain_id != privacy {
            return Err(RuntimeError::InvalidAuthorization);
        }
        resource
            .contract_binding
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?
            .digest()?;
    }
    Ok(Some(scope))
}
