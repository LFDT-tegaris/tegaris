//! Invocation support derived from the exact signed MRPC profile. Never an actor grant.
use super::*;

pub(crate) fn for_mrpc(
    mrpc_profile: &openpc_multi_rpc::runtime_profile::MrpcRuntimeProfile,
) -> InvocationProfileMaterial {
    let mixed = openpc_multi_rpc::runtime_profile::supports_contract_read_and_submission(
        &mrpc_profile.profile_id,
    );
    let deployment = mixed || mrpc_profile.profile_id == "openpc-r1-single-exact-deployment";
    let registry = mrpc_profile.capability_registry_digest.clone();
    let mut invocation_profile_material = InvocationProfileMaterial {
        profile_id: "openpc-r1-contract-read".into(),
        release: "openpc-r1".into(),
        capability_registry_id: "pc.rpc.invocation-capabilities@2".into(),
        capability_registry_digest: registry,
        request_form_registry_id: "pc.rpc.invocation-request-forms@2".into(),
        request_form_registry_digest: Digest::of(b"openpc.rpc.request-forms.v2"),
        error_registry_id: "pc.rpc.errors@2".into(),
        error_registry_digest: Digest::of(b"openpc.rpc.errors.v2"),
        required_capabilities: vec!["CALL_RESULT_DISCLOSURE".into()],
        optional_capabilities: vec!["GAS_ESTIMATE_DISCLOSURE".into()],
        deferred_capabilities: vec!["MULTI_CALL_SIMULATION_DISCLOSURE".into()],
        unsupported_capabilities: vec!["SIGNED_TRANSACTION_SUBMISSION".into()],
        disclosure_policy_digest:
            openpc_runtime_agent::provider_response::call_result_disclosure_policy_digest(),
        transaction_policy_digest: Digest::of(b"openpc.rpc.read-only-transactions.v1"),
        composition_rule_digest: Digest::of(b"openpc.rpc.single-call-composition.v1"),
        state_anchor_policy_digest: Digest::of(b"openpc.rpc.hash-pinned-anchor.v1"),
        fault_precedence_digest: Digest::of(b"openpc.rpc.fail-closed-faults.v1"),
        supported_request_forms: vec!["R1B_SINGLE_CONTRACT_CALL_V2".into()],
        resource_limits_digest: Digest::of(b"openpc.rpc.local-bounds.v1"),
        capability_ceiling: "contract-read".into(),
    };
    if deployment {
        invocation_profile_material.profile_id = "openpc-r1-managed-deployment".into();
        invocation_profile_material.required_capabilities =
            vec!["SIGNED_TRANSACTION_SUBMISSION".into()];
        invocation_profile_material.optional_capabilities =
            vec!["OPERATION_STATUS_DISCLOSURE".into()];
        invocation_profile_material.unsupported_capabilities = vec![
            "CALL_RESULT_DISCLOSURE".into(),
            "GAS_ESTIMATE_DISCLOSURE".into(),
            "ACCESS_LIST_DISCLOSURE".into(),
            "UNSIGNED_TRANSACTION_PREPARATION".into(),
        ];
        invocation_profile_material.supported_request_forms = vec![
            "R1B_SIGNED_CONTRACT_TRANSACTION_V2".into(),
            "R1B_OWNED_OPERATION_STATUS_V2".into(),
        ];
        invocation_profile_material.transaction_policy_digest =
            Digest::of(b"openpc.rpc.deployment-transaction-policy.v1");
        invocation_profile_material.composition_rule_digest =
            Digest::of(b"openpc.rpc.managed-single-deployment.v1");
        invocation_profile_material.capability_ceiling = "managed-deployment".into();
    }
    if mixed {
        invocation_profile_material.profile_id = "openpc-r1-contract-read-and-submission".into();
        invocation_profile_material.required_capabilities = vec![
            "CALL_RESULT_DISCLOSURE".into(),
            "SIGNED_TRANSACTION_SUBMISSION".into(),
        ];
        invocation_profile_material.unsupported_capabilities = vec![
            "GAS_ESTIMATE_DISCLOSURE".into(),
            "ACCESS_LIST_DISCLOSURE".into(),
            "UNSIGNED_TRANSACTION_PREPARATION".into(),
        ];
        invocation_profile_material
            .supported_request_forms
            .insert(0, "R1B_SINGLE_CONTRACT_CALL_V2".into());
        invocation_profile_material.composition_rule_digest =
            Digest::of(b"openpc.rpc.single-call-and-submission.v1");
        invocation_profile_material.capability_ceiling = "contract-read-and-submission".into();
    }
    invocation_profile_material
}
