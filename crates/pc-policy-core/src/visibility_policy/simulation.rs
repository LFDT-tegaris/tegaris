use super::*;
use crate::{
    contract_policy::AdmittedContractPolicy,
    contract_simulation::{
        ContractSimulationResult, SimulationActor, SimulationFact, SimulationOutcome,
        compile_document_with_visibility, complete_simulation_for_subject,
        simulation_compilation_workload,
    },
    semantics::PolicySemanticDocument,
};
use pc_runtime_types::Digest;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VisibilitySimulationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_identity_subject_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_sample: Option<EventSimulationSample>,
    pub visibility_policy_id: String,
    pub purpose: String,
    pub dimensions: Vec<VisibilityDimension>,
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventSimulationSample {
    pub block_number: String,
    pub topics: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VisibilitySimulationInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawal_source: Option<WithdrawalSimulationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_prediction: Option<crate::identity_human_prediction::HumanPolicyPrediction>,
    pub document: PolicySemanticDocument,
    pub admitted: Vec<AdmittedContractPolicy>,
    #[serde(default)]
    pub deployments: Vec<crate::deployment_policy::AdmittedDeploymentPolicy>,
    #[serde(default)]
    pub indexer_inputs: Vec<crate::indexer_policy::IndexerCompilationInput>,
    pub visibility_inputs: Vec<AdmittedVisibilityResource>,
    pub actor: SimulationActor,
    #[serde(default)]
    pub workload_prediction: Option<crate::indexer_policy::WorkloadPolicyPrediction>,
    pub request: VisibilitySimulationRequest,
    pub facts: Vec<Option<SimulationFact>>,
}

pub fn evaluate_visibility_simulation(
    input: &VisibilitySimulationInput,
) -> Result<ContractSimulationResult, String> {
    let historical = input
        .withdrawal_source
        .as_ref()
        .map(|source| source.selected(&input.document, &input.request.visibility_policy_id))
        .transpose()?;
    let selected = match &historical {
        Some((policy, _)) => *policy,
        None => input
            .document
            .visibility_policies
            .iter()
            .find(|policy| policy.policy_id == input.request.visibility_policy_id)
            .ok_or("visibility simulation reference unavailable")?,
    };
    if !label(&input.request.purpose)
        || !unique_labels(&input.request.fields, 64)
        || input.request.dimensions.is_empty()
        || input.request.dimensions.len() > 5
        || input
            .request
            .dimensions
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != input.request.dimensions.len()
    {
        return Err("visibility simulation request rejected".into());
    }
    let (subject, roles, subject_id) = match &selected.subject {
        VisibilitySubject::Role { .. } => {
            use crate::identity_human_prediction::{
                HumanAuthoritySelection, HumanRuntimeAuthorityRequest,
            };
            let prediction = input
                .human_prediction
                .as_ref()
                .ok_or("event reader prediction required")?;
            let subject = input
                .request
                .human_identity_subject_id
                .as_deref()
                .ok_or("event reader required")?;
            let assignment = input
                .request
                .assignment_id
                .as_deref()
                .ok_or("event reader assignment required")?;
            if input.actor.human_identity_subject_id.as_deref() != Some(subject)
                || input.actor.principal_id != prediction.principal_id
                || input.actor.authority_digest != prediction.source_digest
                || input.actor.assignment_id != assignment
                || input.actor.workload_id.is_some()
            {
                return Err("event reader identity mismatch".into());
            }
            let (principal, permissions) = prediction
                .runtime_roles_for(HumanRuntimeAuthorityRequest {
                    participant: &input.document.participant_id,
                    privacy: &input.document.privacy_domain_id,
                    identity_subject: subject,
                    assignment: Some(assignment),
                    selection: HumanAuthoritySelection::VisibilityScope,
                    resource: selected.selector.resource_id(),
                    risk: "LOW",
                })
                .map_err(|_| "event reader authority rejected")?;
            (
                VisibilitySubject::Principal {
                    principal_id: principal.id,
                },
                permissions.roles.into_iter().collect(),
                subject.to_owned(),
            )
        }
        VisibilitySubject::Principal { .. } => (
            VisibilitySubject::Principal {
                principal_id: input.actor.principal_id.clone(),
            },
            input.actor.roles.clone(),
            input.actor.principal_id.clone(),
        ),
        VisibilitySubject::Workload { workload_id } => {
            let prediction = input
                .workload_prediction
                .as_ref()
                .ok_or("visibility workload prediction unavailable")?;
            let (_, roles) = prediction.roles_for(
                workload_id,
                &input.document.participant_id,
                &input.document.privacy_domain_id,
                selected.selector.resource_id(),
            )?;
            (
                VisibilitySubject::Workload {
                    workload_id: workload_id.clone(),
                },
                roles,
                workload_id.clone(),
            )
        }
    };
    compile_document_with_visibility(
        &input.document,
        &input.admitted,
        &input.deployments,
        &input.indexer_inputs,
        &input.visibility_inputs,
        simulation_compilation_workload(&input.document, &subject_id),
        &input.document.digest()?,
    )?;
    let request = VisibilityRequest {
        selector: &selected.selector,
        mode: selected.mode,
        subject: &subject,
        purpose: &input.request.purpose,
        roles: &roles,
    };
    let conditions = |condition: &FactCondition| {
        let Some(index) = input
            .document
            .required_facts
            .iter()
            .position(|fact| fact == condition.fact())
        else {
            return false;
        };
        let Some(Some(fact)) = input.facts.get(index) else {
            return false;
        };
        let digest = Digest::of(crate::pc_cbor_1(condition));
        let results = fact
            .conditions
            .iter()
            .filter(|result| result.condition_digest == digest)
            .collect::<Vec<_>>();
        results.len() == 1
            && results[0].workload_id == subject_id
            && results[0].outcome == "MEMBER_CONFIRMED"
    };
    let evaluated = if matches!(selected.subject, VisibilitySubject::Role { .. }) {
        let sample = input
            .request
            .event_sample
            .as_ref()
            .ok_or("event sample required")?;
        let block = sample
            .block_number
            .parse::<u64>()
            .map_err(|_| "event sample block rejected")?;
        if block.to_string() != sample.block_number
            || sample.topics.len() > EVM_LOG_TOPIC_COUNT
            || sample.topics.iter().any(|topic| !is_topic_word(topic))
        {
            return Err("event sample rejected".into());
        }
        let VisibilitySelector::Event {
            event_signature, ..
        } = &selected.selector
        else {
            return Err("event selector required".into());
        };
        let canonical_abi = match &historical {
            Some((_, abi)) => abi,
            None => {
                &input
                    .visibility_inputs
                    .iter()
                    .find(|resource| resource.selector == selected.selector)
                    .and_then(|resource| resource.contract_binding.as_ref())
                    .ok_or("event sample binding required")?
                    .canonical_abi
            }
        };
        crate::contract_policy::validate_event_topics(
            canonical_abi,
            event_signature,
            &sample.topics,
        )?;
        let rpc = crate::rpc_policy::RpcSurfacePolicy::authorize_event(
            &input.document.rpc_policies,
            &input.document.participant_id,
            &input.document.privacy_domain_id,
            selected.selector.resource_id(),
            "eth_getLogs",
            &roles,
        );
        rpc.and_then(|()| {
            evaluate_event_visibility(
                &input.document.visibility_policies,
                &input.document.required_facts,
                &request,
                &EventRecord {
                    block_number: block,
                    topics: &sample.topics,
                },
                conditions,
            )
        })
    } else {
        evaluate_visibility(
            &input.document.visibility_policies,
            &input.document.required_facts,
            &request,
            conditions,
        )
    };
    let allowed = match evaluated {
        Ok(decision) => {
            input
                .request
                .dimensions
                .iter()
                .all(|dimension| decision.dimensions.contains(dimension))
                && input
                    .request
                    .fields
                    .iter()
                    .all(|field| decision.fields.contains(field))
                && (!matches!(selected.selector, VisibilitySelector::Receipt { .. })
                    || input.request.fields.is_empty())
        }
        Err(RuntimeError::Denied) => false,
        Err(_) => return Err("visibility simulation input rejected".into()),
    };
    complete_simulation_for_subject(
        input,
        &input.actor,
        &input.document,
        &input.facts,
        SimulationOutcome {
            method: "VISIBILITY",
            allowed,
            allow_code: "TYPED_VISIBILITY_ALLOW",
            deny_code: if historical.is_some() {
                EVENT_WITHDRAWAL_DENIAL
            } else {
                "TYPED_VISIBILITY_DENY"
            },
        },
        &subject_id,
    )
}
