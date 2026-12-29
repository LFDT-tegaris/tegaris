use super::*;
use crate::deployment::constructor_cigl::{
    ConstructorCiglInspectionV1, RestrictedConstructorSelectionV1,
};
use pc_policy_core::cigl::settings::ConfiguredCiglSettings;
use serde_json::json;

fn settings(
    publication: &pc_policy_core::deployment_policy::AdmittedDeploymentPolicy,
) -> ConfiguredCiglSettings {
    let definition: pc_policy_core::cigl::settings::CiglSettingsDefinition = serde_json::from_value(json!({
        "schemaVersion":"1.0","scope":{"kind":"CHAIN","chainId":publication.definition.chain_id,
          "networkId":publication.definition.network_id,"genesisDigest":publication.definition.genesis_digest},
        "mode":"HYBRID_STRICT","enforcement":{"ethCall":true,"ethEstimateGas":true,"prepareWrite":true,
          "rawSubmission":true,"deploymentConstructors":true,"runtimeTraceForWrites":true,"reviewedSchemaSubset":true,
          "failClosed":true,"rejectExternalStateOverrides":true},
        "traceLimits":{"maxDepth":128,"maxFrames":2048,"maxResponseBytes":20000000,"timeoutMs":30000},
        "traceProvider":"DEBUG_TRACE_CALL","readinessScope":"METHOD","schemaFallbackEnabled":false,
        "precompileAllowlist":[],"systemContractAllowlist":[],"postMine":{"enabled":true,"freezeOnDivergence":false}
    })).unwrap();
    ConfiguredCiglSettings {
        settings_id: "018f0000-0000-7000-8000-000000000901".into(),
        participant_id: publication.participant_id.clone(),
        privacy_domain_id: publication.privacy_domain_id.clone(),
        publication_operation_id: "018f0000-0000-7000-8000-000000000902".into(),
        publication_authority_digest: Digest::of(b"governed authority"),
        definition_digest: definition.digest().unwrap(),
        definition,
    }
}

#[test]
fn constructor_cigl_inspects_same_complete_pair_and_retains_only_minimized_evidence() {
    let publication = simulation_tests::input("TRANSACTION_CREATE")
        .deployments
        .remove(0);
    let selected =
        RestrictedConstructorSelectionV1::from_governed(&publication, &settings(&publication))
            .unwrap();
    assert_eq!(selected.limits().max_frames, 64);
    assert_eq!(selected.limits().max_response_bytes, 4 * 1024 * 1024);
    let tx = test_transaction_to(9, 2, None, INIT);
    let (_, bound) = bind_publication(&publication, &tx, 100).unwrap();
    let (call, opcodes) = traces(&tx, &bound, None);
    let call = crate::rfc8785_canonical_bytes(&call).unwrap();
    let opcodes = crate::rfc8785_canonical_bytes(&opcodes).unwrap();
    let creation = bound
        .inspect_single_creation(&call, &opcodes, None)
        .unwrap();
    let inspection =
        ConstructorCiglInspectionV1::inspect(&selected, &bound, &creation, &call, &opcodes)
            .unwrap();
    inspection.validate_selection(&selected).unwrap();
    let value = serde_json::to_value(&inspection).unwrap();
    assert_eq!(value["rootExecutionComplete"], true);
    assert_eq!(value["rootFrameCount"], 1);
    assert_eq!(value["rootCreationAttempts"], 1);
    assert_eq!(value["childCreationAttempts"], 0);
    assert_eq!(value["forbiddenInteractionAttempts"], 0);
    assert_eq!(value["opcodeSteps"], 7);
    assert!(value.get("callTrace").is_none());
    assert!(value.get("signedTransaction").is_none());
    for field in ["opcodeSteps", "rootFrameCount", "rootCreationAttempts"] {
        let mut substituted = value.clone();
        substituted[field] = json!(0);
        assert!(
            serde_json::from_value::<ConstructorCiglInspectionV1>(substituted)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    let mut substituted = value.clone();
    substituted["rootExecutionComplete"] = json!(false);
    assert!(
        serde_json::from_value::<ConstructorCiglInspectionV1>(substituted)
            .unwrap()
            .validate()
            .is_err()
    );
    let mut substituted = value;
    substituted["callTrace"] = json!("untrusted");
    assert!(serde_json::from_value::<ConstructorCiglInspectionV1>(substituted).is_err());
    let mut replacement_settings = settings(&publication);
    replacement_settings.definition.trace_limits.max_frames = 32;
    replacement_settings.definition_digest = replacement_settings.definition.digest().unwrap();
    let replacement =
        RestrictedConstructorSelectionV1::from_governed(&publication, &replacement_settings)
            .unwrap();
    assert!(inspection.validate_selection(&replacement).is_err());
}

#[test]
fn constructor_cigl_rejects_foreign_state_reads_and_substituted_trace_pairs() {
    let publication = simulation_tests::input("TRANSACTION_CREATE")
        .deployments
        .remove(0);
    let selected =
        RestrictedConstructorSelectionV1::from_governed(&publication, &settings(&publication))
            .unwrap();
    let tx = test_transaction_to(9, 2, None, INIT);
    let (_, bound) = bind_publication(&publication, &tx, 100).unwrap();
    for op in ["BALANCE", "EXTCODESIZE", "EXTCODEHASH", "EXTCODECOPY"] {
        let (call, mut opcodes) = traces(&tx, &bound, None);
        opcodes["structLogs"][1]["op"] = json!(op);
        let call = crate::rfc8785_canonical_bytes(&call).unwrap();
        let opcodes = crate::rfc8785_canonical_bytes(&opcodes).unwrap();
        let creation = bound
            .inspect_single_creation(&call, &opcodes, None)
            .unwrap();
        assert_eq!(
            ConstructorCiglInspectionV1::inspect(&selected, &bound, &creation, &call, &opcodes)
                .unwrap_err(),
            RuntimeError::Denied
        );
        assert!(
            ConstructorCiglInspectionV1::inspect(&selected, &bound, &creation, &call, b"{}")
                .is_err()
        );
    }
}

#[test]
fn constructor_post_mine_binds_original_transaction_witness_scope_and_observed_block() {
    use crate::deployment::constructor_cigl::ConstructorCiglExpectationV1;
    let publication = simulation_tests::input("TRANSACTION_CREATE")
        .deployments
        .remove(0);
    let selected =
        RestrictedConstructorSelectionV1::from_governed(&publication, &settings(&publication))
            .unwrap();
    let tx = test_transaction_to(9, 2, None, INIT);
    let (constraints, bound) = bind_publication(&publication, &tx, 100).unwrap();
    let (call, opcodes) = traces(&tx, &bound, None);
    let call = crate::rfc8785_canonical_bytes(&call).unwrap();
    let opcodes = crate::rfc8785_canonical_bytes(&opcodes).unwrap();
    let creation = bound
        .inspect_single_creation(&call, &opcodes, None)
        .unwrap();
    let inspection =
        ConstructorCiglInspectionV1::inspect(&selected, &bound, &creation, &call, &opcodes)
            .unwrap();
    let witness = Digest::of("committed PDS witness");
    let request = Digest::of("original request");
    let expected = ConstructorCiglExpectationV1::capture(
        &selected,
        &inspection,
        &bound,
        witness.clone(),
        Digest::of("preflight anchor"),
        request.clone(),
    )
    .unwrap();
    let identity = crate::submission_operation::DeploymentTransactionIdentity::from(&tx);
    expected
        .validate_admission(
            &constraints,
            &identity,
            &hex(tx.hash()),
            request.as_str(),
            Some(&witness),
        )
        .unwrap();
    assert!(
        expected
            .validate_admission(
                &constraints,
                &identity,
                &hex(tx.hash()),
                request.as_str(),
                Some(&Digest::of("substituted witness"))
            )
            .is_err()
    );
    let other = test_transaction_to(10, 2, None, INIT);
    assert!(
        expected
            .validate_admission(
                &constraints,
                &identity,
                &hex(other.hash()),
                request.as_str(),
                Some(&witness)
            )
            .is_err()
    );
    let block = Digest::of("canonical mined block");
    let comparison = expected
        .compare_mined(&bound, &creation, &call, &opcodes, &block, 16)
        .unwrap();
    assert!(comparison.matched());
    assert!(comparison.block_matches(&block, 16));
    assert!(!comparison.block_matches(&Digest::of("reorg block"), 16));
    comparison.validate(&expected).unwrap();
    let mut other_publication = publication.clone();
    other_publication.deployment_policy_id = "018f0000-0000-7000-8000-000000000999".into();
    let other_selection = RestrictedConstructorSelectionV1::from_governed(
        &other_publication,
        &settings(&other_publication),
    )
    .unwrap();
    assert!(
        inspection.validate_selection(&other_selection).is_err(),
        "same definition cannot substitute another governed publication"
    );
    let mut malformed = serde_json::to_value(&comparison).unwrap();
    malformed["mined"]["opcodeSteps"] = json!(0);
    let restored: crate::deployment::constructor_cigl::ConstructorCiglComparisonV1 =
        serde_json::from_value(malformed).unwrap();
    assert!(restored.validate(&expected).is_err());
    let changed_code = [call.as_slice(), b" "].concat();
    assert!(
        expected
            .compare_mined(&bound, &creation, &changed_code, &opcodes, &block, 16)
            .is_err()
    );
}

#[test]
fn constructor_selection_keeps_governance_scope_post_mine_and_unsupported_freeze_guards() {
    let publication = simulation_tests::input("TRANSACTION_CREATE")
        .deployments
        .remove(0);
    for mutation in [
        "freeze",
        "post-mine",
        "constructor",
        "provider",
        "scope",
        "tenant",
    ] {
        let mut settings = settings(&publication);
        match mutation {
            "freeze" => settings.definition.post_mine.freeze_on_divergence = true,
            "post-mine" => settings.definition.post_mine.enabled = false,
            "constructor" => settings.definition.enforcement.deployment_constructors = false,
            "provider" => {
                settings.definition.trace_provider =
                    pc_policy_core::cigl::settings::TraceProvider::TraceCall
            }
            "scope" => {
                settings.definition.scope = pc_policy_core::cigl::settings::SettingsScope::Chain {
                    chain_id: "2".into(),
                    network_id: "other".into(),
                    genesis_digest: format!("sha256:{}", "11".repeat(32)),
                }
            }
            "tenant" => settings.participant_id = "018f0000-0000-7000-8000-000000000999".into(),
            _ => unreachable!(),
        }
        settings.definition_digest = settings.definition.digest().unwrap();
        assert!(
            RestrictedConstructorSelectionV1::from_governed(&publication, &settings).is_err(),
            "{mutation}"
        );
    }
    let factory = simulation_tests::input("CREATE").deployments.remove(0);
    let mut budgets = settings(&factory);
    budgets.definition.trace_limits.max_frames = 1;
    budgets.definition_digest = budgets.definition.digest().unwrap();
    assert!(RestrictedConstructorSelectionV1::from_governed(&factory, &budgets).is_err());
}

pub(crate) fn projection_fixture() -> (
    pc_policy_core::deployment_policy::AdmittedDeploymentPolicy,
    crate::deployment::constructor_cigl::ConstructorCiglResultV1,
    String,
) {
    use crate::deployment::constructor_cigl::{
        ConstructorCiglExpectationV1, ConstructorCiglResultV1,
    };
    let publication = simulation_tests::input("TRANSACTION_CREATE")
        .deployments
        .remove(0);
    let selected =
        RestrictedConstructorSelectionV1::from_governed(&publication, &settings(&publication))
            .unwrap();
    let tx = test_transaction_to(9, 2, None, INIT);
    let (_, bound) = bind_publication(&publication, &tx, 100).unwrap();
    let (call, opcode) = traces(&tx, &bound, None);
    let call = crate::rfc8785_canonical_bytes(&call).unwrap();
    let opcode = crate::rfc8785_canonical_bytes(&opcode).unwrap();
    let creation = bound.inspect_single_creation(&call, &opcode, None).unwrap();
    let inspected =
        ConstructorCiglInspectionV1::inspect(&selected, &bound, &creation, &call, &opcode).unwrap();
    let expected = ConstructorCiglExpectationV1::capture(
        &selected,
        &inspected,
        &bound,
        Digest::of("witness"),
        Digest::of("anchor"),
        Digest::of("request"),
    )
    .unwrap();
    (
        publication,
        ConstructorCiglResultV1::capture(&expected, None).unwrap(),
        hex(tx.hash()),
    )
}

#[test]
fn factory_constructor_cigl_binds_exact_creation_and_preserves_historical_comparison() {
    use crate::deployment::constructor_cigl::{
        ConstructorCiglExpectationV1, ConstructorCiglResultV1,
    };
    for mechanism in ["CREATE", "CREATE2"] {
        let publication = simulation_tests::input(mechanism).deployments.remove(0);
        let selected =
            RestrictedConstructorSelectionV1::from_governed(&publication, &settings(&publication))
                .unwrap();
        let layout = (mechanism == "CREATE2").then_some(Create2Arguments::InitCodeSalt);
        let mut data = calldata(layout, [0x27; 32], INIT);
        let signature = if mechanism == "CREATE2" {
            "deploy(bytes,bytes32)"
        } else {
            "deploy(bytes)"
        };
        data[..4].copy_from_slice(&keccak(signature.as_bytes())[..4]);
        let tx = test_transaction_to(9, 2, Some(FACTORY), &data);
        let (constraints, bound) = bind_publication(&publication, &tx, 100).unwrap();
        let nonce = (mechanism == "CREATE").then_some(7);
        let (call, opcodes) = traces(&tx, &bound, nonce);
        let call_bytes = crate::rfc8785_canonical_bytes(&call).unwrap();
        let opcode_bytes = crate::rfc8785_canonical_bytes(&opcodes).unwrap();
        let creation = bound
            .inspect_single_creation(&call_bytes, &opcode_bytes, nonce)
            .unwrap();
        let inspected = ConstructorCiglInspectionV1::inspect(
            &selected,
            &bound,
            &creation,
            &call_bytes,
            &opcode_bytes,
        )
        .unwrap();
        inspected.validate_selection(&selected).unwrap();
        let value = serde_json::to_value(&inspected).unwrap();
        assert_eq!(value["schemaVersion"], "PC-CONSTRUCTOR-CIGL-INSPECTION-2");
        assert_eq!(value["rootFrameCount"], 1);
        assert_eq!(value["rootCreationAttempts"], 0);
        assert_eq!(value["childCreationAttempts"], 1);
        let expected = ConstructorCiglExpectationV1::capture(
            &selected,
            &inspected,
            &bound,
            Digest::of("witness"),
            Digest::of("anchor"),
            Digest::of("request"),
        )
        .unwrap();
        let archived = serde_json::to_vec(&expected).unwrap();
        let restored: ConstructorCiglExpectationV1 = serde_json::from_slice(&archived).unwrap();
        restored.validate().unwrap();
        assert_eq!(serde_json::to_vec(&restored).unwrap(), archived);
        let mined = restored
            .compare_mined(
                &bound,
                &creation,
                &call_bytes,
                &opcode_bytes,
                &Digest::of("block"),
                19,
            )
            .unwrap();
        assert!(mined.matched());
        assert!(
            ConstructorCiglResultV1::capture(&restored, Some(&mined))
                .unwrap()
                .matched()
        );
        // A direct selection and a factory selection cannot substitute for one another.
        let direct = simulation_tests::input("TRANSACTION_CREATE")
            .deployments
            .remove(0);
        let direct =
            RestrictedConstructorSelectionV1::from_governed(&direct, &settings(&direct)).unwrap();
        assert!(
            selected
                .validate_binding(
                    &bind_publication(
                        &simulation_tests::input("TRANSACTION_CREATE")
                            .deployments
                            .remove(0),
                        &test_transaction_to(9, 2, None, INIT),
                        100
                    )
                    .unwrap()
                    .1
                )
                .is_err()
        );
        assert!(inspected.validate_selection(&direct).is_err());
        for field in [
            "factoryMechanism",
            "rootCreationAttempts",
            "childCreationAttempts",
            "schemaVersion",
        ] {
            let mut substituted = value.clone();
            substituted[field] = match field {
                "factoryMechanism" => json!("Create3"),
                "schemaVersion" => json!("PC-CONSTRUCTOR-CIGL-INSPECTION-1"),
                _ => json!(2),
            };
            assert!(
                serde_json::from_value::<ConstructorCiglInspectionV1>(substituted)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        // Constructor account reads, even without extra call frames, are forbidden.
        for depth in [1, 2] {
            for forbidden in [
                "BALANCE",
                "EXTCODESIZE",
                "EXTCODEHASH",
                "EXTCODECOPY",
                "CALL",
                "CREATE2",
                "SELFDESTRUCT",
            ] {
                let mut bad = opcodes.clone();
                let steps = bad["structLogs"].as_array_mut().unwrap();
                steps.insert(
                    0,
                    json!({"pc":0,"op":forbidden,"gas":90000,"gasCost":3,"depth":depth}),
                );
                let bad_bytes = crate::rfc8785_canonical_bytes(&bad).unwrap();
                let result = bound
                    .inspect_single_creation(&call_bytes, &bad_bytes, nonce)
                    .and_then(|creation| {
                        ConstructorCiglInspectionV1::inspect(
                            &selected,
                            &bound,
                            &creation,
                            &call_bytes,
                            &bad_bytes,
                        )
                    });
                assert!(result.is_err(), "{mechanism} {depth} {forbidden}");
            }
        }
        let mut truncated_child = opcodes.clone();
        let steps = truncated_child["structLogs"].as_array_mut().unwrap();
        let last_child = steps.iter_mut().rfind(|step| step["depth"] == 2).unwrap();
        last_child["op"] = json!("PUSH1");
        let truncated_child = crate::rfc8785_canonical_bytes(&truncated_child).unwrap();
        let result = bound
            .inspect_single_creation(&call_bytes, &truncated_child, nonce)
            .and_then(|creation| {
                ConstructorCiglInspectionV1::inspect(
                    &selected,
                    &bound,
                    &creation,
                    &call_bytes,
                    &truncated_child,
                )
            });
        assert!(
            result.is_err(),
            "missing child terminal must not become complete execution"
        );
        let mut foreign = constraints.clone();
        if let DeploymentRoute::Factory(factory) = &mut foreign.route {
            factory.code_hash[0] ^= 1;
        }
        let foreign = foreign.bind(&tx).unwrap();
        assert!(
            restored
                .compare_mined(
                    &foreign,
                    &creation,
                    &call_bytes,
                    &opcode_bytes,
                    &Digest::of("block"),
                    19
                )
                .is_err()
        );
        let mut extra = call.clone();
        extra["calls"]
            .as_array_mut()
            .unwrap()
            .push(call["calls"][0].clone());
        assert!(
            bound
                .inspect_single_creation(
                    &crate::rfc8785_canonical_bytes(&extra).unwrap(),
                    &opcode_bytes,
                    nonce
                )
                .is_err()
        );
    }
}

#[test]
fn direct_constructor_evidence_omits_factory_fields_for_byte_compatibility() {
    let publication = simulation_tests::input("TRANSACTION_CREATE")
        .deployments
        .remove(0);
    let selected =
        RestrictedConstructorSelectionV1::from_governed(&publication, &settings(&publication))
            .unwrap();
    let tx = test_transaction_to(9, 2, None, INIT);
    let (_, bound) = bind_publication(&publication, &tx, 100).unwrap();
    let (call, opcode) = traces(&tx, &bound, None);
    let call = crate::rfc8785_canonical_bytes(&call).unwrap();
    let opcode = crate::rfc8785_canonical_bytes(&opcode).unwrap();
    let creation = bound.inspect_single_creation(&call, &opcode, None).unwrap();
    let inspected =
        ConstructorCiglInspectionV1::inspect(&selected, &bound, &creation, &call, &opcode).unwrap();
    assert!(
        serde_json::to_value(&inspected)
            .unwrap()
            .get("factoryMechanism")
            .is_none()
    );
    let mut legacy_null = serde_json::to_value(&inspected).unwrap();
    legacy_null["factoryMechanism"] = json!(null);
    assert!(serde_json::from_value::<ConstructorCiglInspectionV1>(legacy_null).is_err());

    let expected = crate::deployment::constructor_cigl::ConstructorCiglExpectationV1::capture(
        &selected,
        &inspected,
        &bound,
        Digest::of("w"),
        Digest::of("a"),
        Digest::of("r"),
    )
    .unwrap();
    let mut legacy_null = serde_json::to_value(&expected).unwrap();
    assert!(legacy_null.get("factoryMechanism").is_none());
    legacy_null["factoryMechanism"] = json!(null);
    assert!(serde_json::from_value::<crate::deployment::constructor_cigl::ConstructorCiglExpectationV1>(legacy_null).is_err());
}
