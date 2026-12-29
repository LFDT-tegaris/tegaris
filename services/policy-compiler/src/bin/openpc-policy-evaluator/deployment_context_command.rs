//! Minimized installed-source readback. This neither grants a capability nor
//! probes Identity, provider transport or serving health.
use openpc_multi_rpc::deployment::constructor_cigl::RestrictedConstructorSelectionV1;
use pc_policy_core::{
    cigl::settings::InstalledCiglSettings,
    invocation::{
        ConfigurationArtifactKind, active_invocation_workload,
        decode_active_invocation_configuration,
    },
};
use pc_runtime_types::Digest;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    bytes: String,
    digest: Digest,
    participant_id: String,
    privacy_domain_id: String,
}

pub fn execute(value: Value) -> Result<Value, ()> {
    let input: Input = serde_json::from_value(value).map_err(|_| ())?;
    let bytes = super::deployment_intent_command::decode(&input.bytes)?;
    let workload = active_invocation_workload(
        &bytes,
        &input.digest,
        &input.participant_id,
        &input.privacy_domain_id,
    )
    .map_err(|_| ())?;
    let configuration =
        decode_active_invocation_configuration(&bytes, &input.digest).map_err(|_| ())?;
    let settings = InstalledCiglSettings::load(
        &bytes,
        &input.digest,
        &input.participant_id,
        &input.privacy_domain_id,
    )
    .map_err(|_| ())?;
    let mut deployments = Vec::new();
    for installed in &configuration.deployment_policies {
        let publication = &installed.publication;
        publication.validate().map_err(|_| ())?;
        if installed.workload_id != workload
            || publication.participant_id != input.participant_id
            || publication.privacy_domain_id != input.privacy_domain_id
        {
            return Err(());
        }
        let definition = &publication.definition;
        let genesis = Digest::parse(
            definition
                .genesis_digest
                .strip_prefix("sha256:")
                .ok_or(())?,
        )
        .map_err(|_| ())?;
        let configured = settings
            .for_environment(
                &input.participant_id,
                &input.privacy_domain_id,
                &definition.chain_id,
                &definition.network_id,
                &genesis,
            )
            .map_err(|_| ())?;
        let selected = configured.and_then(|settings| {
            RestrictedConstructorSelectionV1::from_governed(publication, settings).ok()
        });
        deployments.push(json!({"deploymentPolicyId":format!("urn:openpc:resource:{}",publication.deployment_policy_id),"definitionDigest":definition_digest(&publication.definition_digest)?,
            "chainId":definition.chain_id,"networkId":definition.network_id,"genesisDigest":definition.genesis_digest,
            "requiredRoles":definition.required_roles,"expiresAt":definition.expires_at,
            "constructorCiglSupported":selected.is_some(),"constructorSettingsId":configured.map(|value|format!("urn:openpc:resource:{}",value.settings_id)),
            "constructorProfileDigest":selected.as_ref().map(|value|format!("sha256:{}",value.profile_digest().as_str())),
            "constructorLimits":selected.map(|value|value.limits())}));
    }
    let providers:Vec<_>=configuration.resource_artifacts.iter().filter(|value|value.artifact_kind==ConfigurationArtifactKind::ProviderProfile)
        .map(|value|json!({"providerProfileId":format!("urn:openpc:resource:{}",value.artifact_id),"artifactDigest":format!("sha256:{}",value.artifact_digest.as_str())})).collect();
    Ok(
        json!({"identity":"PC-DEPLOYMENT-CONTEXT-1","authority":"NONE","workloadId":workload,"deployments":deployments,"providers":providers}),
    )
}
fn definition_digest(value: &str) -> Result<&str, ()> {
    if value.starts_with("sha256:") {
        Ok(value)
    } else {
        Err(())
    }
}
