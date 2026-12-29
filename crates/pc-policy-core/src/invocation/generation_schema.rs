//! Native generation versions are distinct from semantic-document versions.
//! New role/event meaning never travels under the historical 1.0 identity.
use super::ActiveInvocationPolicyGenerationV1;
use crate::{
    rpc_policy::RpcSurfacePolicy,
    visibility_policy::{VisibilityPolicy, VisibilitySubject},
};
use pc_runtime_types::{RuntimeError, RuntimeResult};

pub const LEGACY_GENERATION_SCHEMA: &str = "1.0";
pub const ROLE_EVENT_GENERATION_SCHEMA: &str = "1.1";
pub const EVENT_LIFECYCLE_GENERATION_SCHEMA: &str = "1.2";

pub fn is_deny_all_generation(value: &ActiveInvocationPolicyGenerationV1) -> bool {
    value.schema_version == EVENT_LIFECYCLE_GENERATION_SCHEMA && value.assets.is_empty()
        && value.root_asset_ids.is_empty() && value.deployment_policies.is_empty()
        && value.indexer_policies.is_empty() && value.visibility_policies.is_empty()
}

pub fn generation_schema_for(
    rpc: &[RpcSurfacePolicy],
    visibility: &[VisibilityPolicy],
) -> &'static str {
    if rpc.iter().any(|policy| {
        policy.event_scope.is_some()
            || policy.schema_version != crate::rpc_policy::LEGACY_RPC_SCHEMA_VERSION
    }) || visibility.iter().any(|policy| {
        matches!(policy.subject, VisibilitySubject::Role { .. })
            || policy.event_filter.is_some()
            || policy.owner_policy_id.is_some()
    }) {
        ROLE_EVENT_GENERATION_SCHEMA
    } else {
        LEGACY_GENERATION_SCHEMA
    }
}

pub(super) fn validate_generation_schema(
    value: &ActiveInvocationPolicyGenerationV1,
) -> RuntimeResult<()> {
    if !matches!(
        value.schema_version.as_str(),
        LEGACY_GENERATION_SCHEMA | ROLE_EVENT_GENERATION_SCHEMA | EVENT_LIFECYCLE_GENERATION_SCHEMA
    ) || (value.schema_version == LEGACY_GENERATION_SCHEMA
        && generation_schema_for(&value.rpc_policies, &value.visibility_policies)
            != LEGACY_GENERATION_SCHEMA)
    {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(())
}
