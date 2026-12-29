use pc_policy_core::cigl::grants::{
    InteractionGrant,
    dependencies::{
        DependencyCapability, NestedDependency, ReviewedDependencyGrant, verify_nested_bundle,
    },
};
use pc_policy_core::cigl::settings::{CiglSettingsDefinition, ConfiguredCiglSettings};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DependencyBundle {
    dependencies: Vec<NestedDependency>,
    source: InteractionGrant,
    capability: DependencyCapability,
    reviewed: Vec<ReviewedDependencyGrant>,
    current_grants: Vec<InteractionGrant>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfigurationTransition {
    previous_configuration_cbor: Vec<u8>,
    previous_configuration_digest: Digest,
    configuration_cbor: Vec<u8>,
    configuration_digest: Digest,
    provider_resource_id: String,
    provider_artifact_digest: Digest,
    #[serde(default)]
    add_write_route: bool,
    #[serde(default)]
    write_budget_transition: bool,
}

pub(super) fn execute(command: &str, value: Value) -> RuntimeResult<Value> {
    match command {
        "VALIDATE_CIGL_POLICY_RENEWAL" => {
            let input: pc_policy_core::cigl::policy_renewal::PolicyRenewalComparison =
                serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
            let incompatible = input.incompatible_methods()?;
            Ok(
                json!({"identity":"PC-CIGL-POLICY-RENEWAL-1", "authority":"NONE",
                "compatible":incompatible.is_empty(), "incompatibleMethods":incompatible}),
            )
        }
        "VALIDATE_CIGL_CONFIGURATION_TRANSITION" => {
            let input: ConfigurationTransition =
                serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
            use openpc_multi_rpc::cigl::configuration_transition::{
                validate_provider_configuration_transition, validate_write_budget_transition,
                validate_policy_transition,
            };
            let validate = if input.write_budget_transition && !input.add_write_route {
                validate_write_budget_transition
            } else if input.add_write_route && !input.write_budget_transition {
                validate_policy_transition
            } else if input.add_write_route {
                return Err(RuntimeError::InvalidInput);
            } else {
                validate_provider_configuration_transition
            };
            validate(
                &input.previous_configuration_cbor, &input.previous_configuration_digest,
                &input.configuration_cbor, &input.configuration_digest,
                &input.provider_resource_id, &input.provider_artifact_digest,
            )?;
            Ok(json!({"identity":"PC-CIGL-CONFIGURATION-TRANSITION-1", "authority":"NONE"}))
        }
        "VALIDATE_CIGL_DEPENDENCIES" => {
            let bundle: DependencyBundle =
                serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
            verify_nested_bundle(
                &bundle.dependencies,
                &bundle.source,
                bundle.capability,
                &bundle.reviewed,
                &bundle.current_grants,
            )?;
            let grants = bundle.current_grants.iter().map(|grant| Ok(json!({"grantId":grant.grant_id,"digest":format!("sha256:{}",grant.digest()?.as_str())}))).collect::<RuntimeResult<Vec<_>>>()?;
            Ok(json!({"identity":"PC-CIGL-DEPENDENCY-BUNDLE-1","authority":"NONE","grants":grants}))
        }
        "VALIDATE_CIGL_GRANT" => {
            let grant: pc_policy_core::cigl::grants::InteractionGrant =
                serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
            let digest = grant.digest()?;
            Ok(
                json!({"identity":"PC-CIGL-GRANT-1","authority":"NONE","grantDigest":format!("sha256:{}",digest.as_str())}),
            )
        }
        "VALIDATE_CIGL_SETTINGS" => {
            let definition: CiglSettingsDefinition =
                serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
            Ok(json!({ "identity":"PC-CIGL-SETTINGS-1", "authority":"NONE",
                "definitionDigest":format!("sha256:{}", definition.digest()?.as_str()), "definition":definition }))
        }
        "ENCODE_CIGL_SETTINGS_SOURCE" => {
            let source: ConfiguredCiglSettings =
                serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
            let bytes = source.to_cbor()?;
            Ok(
                json!({ "identity":"PC-CIGL-SETTINGS-SOURCE-1", "authority":"NONE",
                "configurationArtifactCbor":format!("0x{}", super::hex(&bytes)),
                "configurationArtifactDigest":format!("sha256:{}", Digest::of(bytes).as_str()) }),
            )
        }
        _ => Err(RuntimeError::InvalidInput),
    }
}
