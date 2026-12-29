use super::*;
use pc_policy_core::invocation::{
    ActiveInvocationConfigurationV1, ConfigurationArtifactV1, InvocationConfigurationScope,
    encode_active_invocation_configuration,
};
use pc_provider_api::{ProviderProfileV1, encode_provider_profile_pc_cbor};
use serde_json::json;

fn profile() -> ProviderProfileV1 {
    serde_json::from_value(json!({
        "profile_id":"provider", "profile_version":"1", "profile_digest":"old-profile",
        "provider_instance_id":"instance", "provider_release_digest":"release", "provider_build_digest":"build",
        "configuration_digest":"old-source", "chain_id":"92870", "genesis_hash":"genesis", "network_id":"92870",
        "tls_credential_identity":"credential", "tls_credential_fingerprint":"fingerprint", "trust_epoch":1,
        "json_rpc_version":"2.0", "method_data_classes":[{"method":"eth_call", "data_class":"call-result"}],
        "request_schema_digest":"request", "response_schema_digest":"response", "normalization_rule_digest":"normalization",
        "limits":{"max_request_bytes":1024,"max_response_bytes":4096,"max_range":1,"max_batch":1},
        "privacy_behavior_digest":"privacy", "failure_behavior_digest":"failure", "rate_limit_contract_digest":"rate",
        "capability_profile_digest":"capability", "maximum_response_classification":"participant-confidential",
        "idempotency":"IdempotentRead", "route_plan":"SingleExact", "read_retry_budget":0,
        "timeout_budget_millis":100, "corpus_digest":"corpus", "conformance_receipt_digest":"receipt",
        "lifecycle":"Active", "evidence_refs":["evidence"]
    })).unwrap()
}
fn artifact(profile: &ProviderProfileV1) -> ConfigurationArtifactV1 {
    let payload_cbor = encode_provider_profile_pc_cbor(profile).unwrap();
    ConfigurationArtifactV1 {
        artifact_id: "provider".into(),
        artifact_kind: ConfigurationArtifactKind::ProviderProfile,
        artifact_digest: Digest::of(&payload_cbor),
        payload_cbor,
    }
}
fn configuration(profile: &ProviderProfileV1) -> ActiveInvocationConfigurationV1 {
    ActiveInvocationConfigurationV1 {
        participant_scope: None,
        schema_version: "1.0".into(),
        workload_scope: Some(InvocationConfigurationScope {
            participant_id: "participant".into(),
            privacy_domain_id: "privacy".into(),
            workload_id: "workload".into(),
        }),
        assets: vec![],
        visibility_resources: vec![],
        deployment_policies: vec![],
        resource_artifacts: vec![artifact(profile)],
    }
}
fn next_profile() -> ProviderProfileV1 {
    let mut next = profile();
    next.configuration_digest = "new-source".into();
    next.profile_digest = "new-profile".into();
    next
}
fn check(
    previous: &ActiveInvocationConfigurationV1,
    next: &ActiveInvocationConfigurationV1,
) -> RuntimeResult<()> {
    let a = encode_active_invocation_configuration(previous)?;
    let b = encode_active_invocation_configuration(next)?;
    validate_provider_configuration_transition(
        &a,
        &Digest::of(&a),
        &b,
        &Digest::of(&b),
        "provider",
        &next.resource_artifacts[0].artifact_digest,
    )
}
#[test]
fn configuration_transition_preserves_all_non_provider_authority() {
    let old = configuration(&profile());
    let next = configuration(&next_profile());
    check(&old, &next).unwrap();
    let mut foreign = next.clone();
    foreign.workload_scope.as_mut().unwrap().privacy_domain_id = "foreign".into();
    assert!(check(&old, &foreign).is_err());
    let mut extra = next.clone();
    let mut artifact = extra.resource_artifacts[0].clone();
    artifact.artifact_id = "extra".into();
    extra.resource_artifacts.push(artifact);
    assert!(check(&old, &extra).is_err());
    assert!(check(&old, &old).is_err());
}
#[test]
fn configuration_transition_rejects_provider_authority_and_routing_changes() {
    let old = configuration(&profile());
    for change in [
        "chain",
        "genesis",
        "tls",
        "capability",
        "retry",
        "methods",
        "limits",
        "instance",
        "receipt",
    ] {
        let mut next = next_profile();
        match change {
            "chain" => next.chain_id = "other".into(),
            "genesis" => next.genesis_hash = "other".into(),
            "tls" => next.tls_credential_fingerprint = "other".into(),
            "capability" => next.capability_profile_digest = "other".into(),
            "retry" => next.read_retry_budget = 1,
            "methods" => next.method_data_classes[0].method = "eth_getBalance".into(),
            "limits" => next.limits.max_response_bytes += 1,
            "instance" => next.provider_instance_id = "other".into(),
            "receipt" => next.conformance_receipt_digest = "other".into(),
            _ => unreachable!(),
        }
        assert!(check(&old, &configuration(&next)).is_err(), "{change}");
    }
}
#[test]
fn configuration_transition_authenticates_both_inputs_and_exact_selected_artifact() {
    let a = encode_active_invocation_configuration(&configuration(&profile())).unwrap();
    let next = configuration(&next_profile());
    let b = encode_active_invocation_configuration(&next).unwrap();
    let artifact_digest = &next.resource_artifacts[0].artifact_digest;
    for (old_digest, new_digest, provider, selected) in [
        (
            Digest::of("wrong"),
            Digest::of(&b),
            "provider",
            artifact_digest.clone(),
        ),
        (
            Digest::of(&a),
            Digest::of("wrong"),
            "provider",
            artifact_digest.clone(),
        ),
        (
            Digest::of(&a),
            Digest::of(&b),
            "foreign",
            artifact_digest.clone(),
        ),
        (
            Digest::of(&a),
            Digest::of(&b),
            "provider",
            Digest::of("wrong"),
        ),
    ] {
        assert!(
            validate_provider_configuration_transition(
                &a,
                &old_digest,
                &b,
                &new_digest,
                provider,
                &selected
            )
            .is_err()
        );
    }
    let mut malformed = b;
    malformed.push(0);
    assert!(
        validate_provider_configuration_transition(
            &a,
            &Digest::of(&a),
            &malformed,
            &Digest::of(&malformed),
            "provider",
            artifact_digest
        )
        .is_err()
    );
}

fn settings_artifact(timeout: u32, successor: bool) -> ConfigurationArtifactV1 {
    use pc_policy_core::cigl::settings::ConfiguredCiglSettings;
    let definition = serde_json::from_value(json!({
        "schemaVersion":"1.0","scope":{"kind":"ALL_CHAINS"},"mode":"HYBRID_STRICT",
        "enforcement":{"ethCall":true,"ethEstimateGas":true,"prepareWrite":true,
            "rawSubmission":true,"deploymentConstructors":true,"runtimeTraceForWrites":true,
            "reviewedSchemaSubset":true,"failClosed":true,"rejectExternalStateOverrides":true},
        "traceLimits":{"maxDepth":8,"maxFrames":64,"maxResponseBytes":2000000,"timeoutMs":timeout},
        "traceProvider":"DEBUG_TRACE_CALL","readinessScope":"METHOD","schemaFallbackEnabled":false,
        "precompileAllowlist":[],"systemContractAllowlist":[],
        "postMine":{"enabled":true,"freezeOnDivergence":false}
    }))
    .unwrap();
    let source = ConfiguredCiglSettings {
        settings_id: if successor {
            "018f0000-0000-7000-8000-000000000302"
        } else {
            "018f0000-0000-7000-8000-000000000301"
        }
        .into(),
        participant_id: "018f0000-0000-7000-8000-000000000101".into(),
        privacy_domain_id: "018f0000-0000-7000-8000-000000000201".into(),
        publication_operation_id: if successor {
            "018f0000-0000-7000-8000-000000000402"
        } else {
            "018f0000-0000-7000-8000-000000000401"
        }
        .into(),
        publication_authority_digest: Digest::of("independent-publication"),
        definition_digest: pc_policy_core::cigl::settings::CiglSettingsDefinition::digest(
            &definition,
        )
        .unwrap(),
        definition,
    };
    let payload_cbor = source.to_cbor().unwrap();
    ConfigurationArtifactV1 {
        artifact_id: source.settings_id,
        artifact_kind: ConfigurationArtifactKind::CiglSettings,
        artifact_digest: Digest::of(&payload_cbor),
        payload_cbor,
    }
}

fn settings_configuration() -> ActiveInvocationConfigurationV1 {
    let mut config = configuration(&profile());
    config.assets = vec![pc_policy_core::invocation::InvocationConfigurationAssetV1 {
        asset_id: "source-provenance".into(),
        runtime_binding_id: None,
        transaction_policy: None,
        tenant_id: "018f0000-0000-7000-8000-000000000101".into(),
        privacy_domain_id: "018f0000-0000-7000-8000-000000000201".into(),
        workload_id: "settings-source-workload".into(),
        rpc_method: "eth_call".into(),
        request_class: pc_runtime_types::RequestClass::Read,
        chain_id: "92870".into(),
        network_id: "watr-testnet".into(),
        genesis_digest: Digest::of("genesis"),
        contract_address: [1; 20],
        proxy_address: None,
        implementation_address: None,
        code_digest: Digest::of("code"),
        implementation_code_digest: None,
        abi_digest: Digest::of("abi"),
        canonical_signature: "read()".into(),
        selector: [1; 4],
        input_types: vec![],
        named_sets: vec![],
    }];
    config
        .resource_artifacts
        .push(settings_artifact(15000, false));
    config
}

#[test]
fn settings_budget_transition_preserves_provider_and_every_other_authority() {
    let old = settings_configuration();
    let mut next = old.clone();
    next.resource_artifacts[1] = settings_artifact(30000, true);
    check(&old, &next).unwrap();
    let mut foreign = next.clone();
    foreign.workload_scope.as_mut().unwrap().privacy_domain_id = "foreign".into();
    assert!(check(&old, &foreign).is_err());
    let mut added = next.clone();
    added
        .resource_artifacts
        .push(next.resource_artifacts[1].clone());
    assert!(check(&old, &added).is_err());
    let mut provider_change = next.clone();
    provider_change.resource_artifacts[0] = artifact(&next_profile());
    assert!(check(&old, &provider_change).is_err());
    assert!(check(&old, &old).is_err());
}

#[test]
fn settings_budget_transition_rejects_reused_identity_weakened_checks_and_bad_bindings() {
    use pc_policy_core::cigl::settings::ConfiguredCiglSettings;
    let old = settings_configuration();
    for change in [
        "identity",
        "operation",
        "participant",
        "privacy",
        "enforcement",
        "post-mine",
        "scope",
        "frames",
        "digest",
        "same-budget",
        "smaller-budget",
        "oversized-budget",
    ] {
        let mut next = old.clone();
        let artifact = settings_artifact(30000, true);
        let mut source = ConfiguredCiglSettings::from_cbor(&artifact.payload_cbor).unwrap();
        let original =
            ConfiguredCiglSettings::from_cbor(&old.resource_artifacts[1].payload_cbor).unwrap();
        match change {
            "identity" => source.settings_id = original.settings_id,
            "operation" => source.publication_operation_id = original.publication_operation_id,
            "participant" => source.participant_id = "018f0000-0000-7000-8000-000000000102".into(),
            "privacy" => source.privacy_domain_id = "018f0000-0000-7000-8000-000000000202".into(),
            "enforcement" => source.definition.enforcement.fail_closed = false,
            "post-mine" => source.definition.post_mine.enabled = false,
            "scope" => {
                source.definition.scope = pc_policy_core::cigl::settings::SettingsScope::Chain {
                    chain_id: "92870".into(),
                    network_id: "watr".into(),
                    genesis_digest: format!("sha256:{}", Digest::of("genesis").as_str()),
                }
            }
            "frames" => source.definition.trace_limits.max_frames += 1,
            "same-budget" => source.definition.trace_limits.timeout_ms = 15000,
            "smaller-budget" => source.definition.trace_limits.timeout_ms = 10000,
            "oversized-budget" => source.definition.trace_limits.timeout_ms = 30001,
            "digest" => {}
            _ => unreachable!(),
        }
        source.definition_digest = Digest::of(
            pc_runtime_types::canonical_bytes(&serde_json::to_value(&source.definition).unwrap())
                .unwrap(),
        );
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&source, &mut bytes).unwrap();
        next.resource_artifacts[1] = ConfigurationArtifactV1 {
            artifact_id: source.settings_id,
            artifact_kind: ConfigurationArtifactKind::CiglSettings,
            artifact_digest: if change == "digest" {
                Digest::of("wrong")
            } else {
                Digest::of(&bytes)
            },
            payload_cbor: bytes,
        };
        assert!(check(&old, &next).is_err(), "{change}");
    }
}
