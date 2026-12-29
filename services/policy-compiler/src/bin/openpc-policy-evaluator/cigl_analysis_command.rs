//! Shared cryptographic verifier for durable analysis evidence. The caller
//! resolves pinned target trust and approved job bindings from its own owners.
use super::deployment_intent_command::decode;
use openpc_multi_rpc::cigl::analysis::read_receipt::{
    AnalysisJobBindings, VerifiedAnalysisReceipt,
};
use pc_policy_core::cigl::analysis::review::MethodAnalysisReview;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Read {
    signed_bytes: String,
    verification_key: String,
    expected: AnalysisJobBindings,
    now_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Review {
    receipt: Read,
    review: MethodAnalysisReview,
}
pub(super) fn review(value: Value) -> RuntimeResult<Value> {
    let input: Review = serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
    let receipt = verify(input.receipt)?;
    input.review.validate_analysis(receipt.analysis())?;
    Ok(
        json!({"identity":"PC-CIGL-ANALYSIS-REVIEW-1","authority":"NONE",
        "receiptDigest":format!("sha256:{}",receipt.digest().as_str()),
        "analysisDigest":format!("sha256:{}",receipt.analysis().digest()?.as_str())}),
    )
}

fn verify(input: Read) -> RuntimeResult<VerifiedAnalysisReceipt> {
    let signed = decode(&input.signed_bytes).map_err(|_| RuntimeError::InvalidInput)?;
    let key = decode(&input.verification_key).map_err(|_| RuntimeError::InvalidInput)?;
    input.expected.verify_for_job(&signed, &key, input.now_ms)
}

pub(super) fn execute(value: Value) -> RuntimeResult<Value> {
    let input: Read = serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
    let receipt = verify(input)?;
    let actions = receipt.analysis().interactions.iter().enumerate()
        .map(|(index, action)| Ok(json!({"actionDigest":format!("sha256:{}",action.action_digest()?.as_str()), "interactionIndex":index})))
        .collect::<RuntimeResult<Vec<_>>>()?;
    Ok(
        json!({"identity":"PC-CIGL-ANALYSIS-1","authority":"OBSERVATION_ONLY",
        "receiptDigest":format!("sha256:{}",receipt.digest().as_str()),
        "analysisDigest":format!("sha256:{}",receipt.analysis().digest()?.as_str()),
        "observedAtMs":receipt.observed_at_ms(),"unresolvedCount":receipt.analysis().unresolved_count(),
        "analysis":receipt.analysis(),"actions":actions}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> Value {
        json!({
            "analysisId":"019963de-8824-7000-8000-000000000001",
            "targetRuntimeId":"019963de-8824-7000-8000-000000000002",
            "capsuleDigest":"ab".repeat(32), "participantId":"participant", "privacyDomainId":"privacy",
            "workloadId":"workload", "rootRuntimeBindingId":"binding", "rootContractMethodPolicyId":"method",
            "policyGenerationDigest":"cd".repeat(32), "createdAtMs":100,"expiresAtMs":200,
        })
    }

    #[test]
    fn cigl_verifier_expected_kind_is_closed_and_never_invents_a_read_transaction_hash() {
        let mut signed = job();
        signed["transactionHash"] = json!(vec![1_u8; 32]);
        assert!(matches!(
            serde_json::from_value::<AnalysisJobBindings>(signed.clone()).unwrap(),
            AnalysisJobBindings::Signed(_)
        ));
        let mut read = job();
        read["executionKind"] = json!("ETH_CALL");
        read["executionContextVersion"] = json!("1.0");
        read["callIntentDigest"] = json!("ef".repeat(32));
        assert!(matches!(
            serde_json::from_value::<AnalysisJobBindings>(read.clone()).unwrap(),
            AnalysisJobBindings::Read(_)
        ));
        read["transactionHash"] = json!(vec![1_u8; 32]);
        assert!(serde_json::from_value::<AnalysisJobBindings>(read).is_err());
        signed["callIntentDigest"] = json!("ef".repeat(32));
        assert!(serde_json::from_value::<AnalysisJobBindings>(signed).is_err());
    }
}
