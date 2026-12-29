//! Administrative policy simulation over actual signed bytes. No provider I/O,
//! wallet association, creation proof or execution authorization is inferred.
use super::bind_publication;
use crate::signed_transaction::SignedTransaction;
use pc_policy_core::{
    contract_policy::AdmittedContractPolicy,
    contract_simulation::{
        ContractSimulationResult, SimulationActor, SimulationFact, SimulationOutcome,
        compile_document_with_indexers, complete_simulation,
    },
    deployment_policy::{AdmittedDeploymentPolicy, DeploymentEligibility, deployment_eligibility},
    indexer_policy::WorkloadPolicyPrediction,
    invocation_capability::InvocationCapability,
    semantics::PolicySemanticDocument,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentSimulationRequest {
    pub deployment_policy_id: String,
    pub method: String,
    pub signed_transaction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_target_id: Option<String>,
}

/// Prospective configuration from the scoped provider/source owner, not a
/// connection lease or proof that a candidate policy is installed or serving.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentSimulationContext {
    pub mode: String,
    pub runtime_target_id: String,
    pub source_digest: String,
    pub risk_class: String,
    pub provider_artifact_cbor: Vec<u8>,
    pub provider_artifact_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentSimulationInput {
    pub document: PolicySemanticDocument,
    pub admitted: Vec<AdmittedContractPolicy>,
    pub deployments: Vec<AdmittedDeploymentPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indexer_inputs: Vec<pc_policy_core::indexer_policy::IndexerCompilationInput>,
    pub actor: SimulationActor,
    pub request: DeploymentSimulationRequest,
    pub facts: Vec<Option<SimulationFact>>,
    /// Service clock used only for expiry. Public input cannot supply this field.
    pub evaluated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_prediction: Option<WorkloadPolicyPrediction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_context: Option<DeploymentSimulationContext>,
}

/// Pure advisory prediction used by the administrative simulator and the
/// Control deny-only gate. It must never be converted to runtime authority.
pub fn predict_eligibility(
    input: &DeploymentSimulationInput,
) -> Result<DeploymentEligibility, String> {
    if input.request.method != "eth_sendRawTransaction" {
        return Err("deployment simulation method rejected".into());
    }
    let workload = input
        .request
        .workload_id
        .as_deref()
        .filter(|workload| workload.starts_with("urn:openpc:workload:"))
        .ok_or("deployment workload context unavailable")?;
    let context = input
        .deployment_context
        .as_ref()
        .ok_or("deployment target context unavailable")?;
    let prediction = input
        .workload_prediction
        .as_ref()
        .ok_or("deployment workload context unavailable")?;
    if context.mode != "PROSPECTIVE_SIMULATION"
        || context.risk_class != "HIGH"
        || input.request.runtime_target_id.as_deref()
            != Some(format!("urn:openpc:resource:{}", context.runtime_target_id).as_str())
        || !uuid::Uuid::parse_str(&context.runtime_target_id).is_ok_and(|id| {
            id.get_version_num() == 7 && id.to_string() == context.runtime_target_id
        })
        || input.actor.workload_id.as_deref() != Some(workload)
        || context.source_digest.len() != 64
        || !context
            .source_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || prediction.evaluated_at_ns
            != input
                .evaluated_at_ms
                .checked_mul(1_000_000)
                .ok_or("simulation clock rejected")?
                .to_string()
    {
        return Err("deployment simulation source binding rejected".into());
    }
    let provider = crate::qualify_provider_profile(
        &context.provider_artifact_cbor,
        &context.provider_artifact_digest,
    )
    .map_err(|_| "deployment provider context rejected")?;
    if provider.idempotency != pc_provider_api::IdempotencyClass::GovernedWrite
        || provider.route_plan != pc_provider_api::RoutePlanDraftV1::SingleExact
        || provider.read_retry_budget != 0
    {
        return Err("deployment provider context rejected".into());
    }
    let raw = input
        .request
        .signed_transaction
        .strip_prefix("0x")
        .filter(|raw| {
            !raw.is_empty()
                && raw.len().is_multiple_of(2)
                && raw.len() <= pc_policy_core::transaction_policy::MAX_RAW_TRANSACTION_BYTES * 2
                && raw
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or("deployment transaction encoding rejected")?;
    let raw = raw
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(
                std::str::from_utf8(pair)
                    .map_err(|_| "deployment transaction encoding rejected")?,
                16,
            )
            .map_err(|_| "deployment transaction encoding rejected")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let transaction =
        SignedTransaction::decode(&raw).map_err(|_| "deployment transaction rejected")?;
    let compiled = compile_document_with_indexers(
        &input.document,
        &input.admitted,
        &input.deployments,
        &input.indexer_inputs,
        workload,
        &input.document.digest()?,
    )?;
    let selected = compiled
        .deployment_policies
        .iter()
        .find(|policy| {
            policy.publication().deployment_policy_id == input.request.deployment_policy_id
        })
        .ok_or("deployment simulation policy missing")?;
    let publication = selected.publication();
    if publication.definition.chain_id != provider.chain_id
        || publication.definition.network_id != provider.network_id
        || publication.definition.genesis_digest != provider.genesis_hash
    {
        return Err("deployment provider environment rejected".into());
    }
    let (_, roles) = prediction.runtime_roles_for(
        workload,
        &input.document.participant_id,
        &input.document.privacy_domain_id,
        &publication.deployment_policy_id,
        InvocationCapability::SignedTransactionSubmission,
        &context.risk_class,
    )?;
    let eligibility = if !roles.is_empty()
        && bind_publication(publication, &transaction, input.evaluated_at_ms).is_ok()
    {
        deployment_eligibility(publication, &input.document.rpc_policies, &roles)
    } else {
        DeploymentEligibility::Ineligible
    };
    Ok(eligibility)
}

pub fn evaluate(input: &DeploymentSimulationInput) -> Result<ContractSimulationResult, String> {
    let eligibility = predict_eligibility(input)?;
    let allowed = eligibility == DeploymentEligibility::Eligible;
    // The service clock is checked above and against credential/grant expiry,
    // but is not semantic source identity. Otherwise an unchanged prediction
    // could never survive the governed simulation/review/activation readback.
    // This normalization is confined to the new deployment prediction input.
    let mut digest_input = input.clone();
    digest_input
        .workload_prediction
        .as_mut()
        .ok_or("deployment workload context unavailable")?
        .evaluated_at_ns = "0".into();
    complete_simulation(
        &digest_input,
        &input.actor,
        &input.document,
        &input.facts,
        SimulationOutcome {
            method: &input.request.method,
            allowed,
            allow_code: "TYPED_DEPLOYMENT_ALLOW",
            deny_code: if eligibility == DeploymentEligibility::ExplicitRpcDeny {
                "TYPED_RPC_POLICY_DENY"
            } else {
                "TYPED_DEPLOYMENT_DENY"
            },
        },
    )
}
