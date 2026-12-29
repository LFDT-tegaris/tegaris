use super::transaction_access::{CanonicalTransaction, TransactionAccess};
use pc_policy_core::{
    contract_policy::{
        event_signature_for_topic,
        explorer_abi::{PublicAbiItem, explorer_abi_event},
        validate_event_payload,
    },
    event_stream::{
        query::MAX_EVENT_READ_LOGS,
        record::{EventLog, quantity},
    },
    fact_condition::FactCondition,
    semantics::FactReference,
    visibility_policy::{
        AdmittedVisibilityResource, EVENT_READ_PURPOSE, EventRecord, VisibilityDimension,
        VisibilityMode, VisibilityPolicy, VisibilityRequest, VisibilitySelector, VisibilitySubject,
        evaluate_event_visibility,
    },
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::Serialize;
use serde_json::Value;
use std::cell::Cell;

pub struct HistoricalEventPolicy<'a> {
    pub resource: &'a AdmittedVisibilityResource,
    pub current_policies: &'a [VisibilityPolicy],
    pub required_facts: &'a [FactReference],
    pub mode: VisibilityMode,
    pub principal_id: &'a str,
    pub active_roles: &'a [String],
}

#[derive(Serialize)]
pub struct VisibleHistoricalEvent {
    pub address: String,
    pub name: String,
}

fn unavailable() -> RuntimeError {
    RuntimeError::ResponseWithheld
}

pub(super) fn log_projection(
    canonical: &CanonicalTransaction<'_>,
    log: &EventLog,
    policy: HistoricalEventPolicy<'_>,
    condition: impl Fn(&FactCondition, &EventLog) -> RuntimeResult<bool>,
) -> RuntimeResult<Option<VisibleHistoricalEvent>> {
    let resource = policy.resource;
    let Some(binding) = resource.contract_binding.as_ref() else {
        return Err(unavailable());
    };
    let VisibilitySelector::Event {
        event_signature,
        abi_digest,
        ..
    } = &resource.selector
    else {
        return Err(unavailable());
    };
    if !super::event_bindings::binding_matches_chain(
        binding,
        canonical.chain_id,
        canonical.network_id,
        canonical.genesis_hash,
    )
        || resource.participant_id != canonical.participant_id
        || resource.privacy_domain_id != canonical.privacy_domain_id
        || binding.contract_address != log.address
        || *abi_digest != binding.abi_digest
        || event_signature_for_topic(&binding.canonical_abi, &log.topics[0])
            .map_err(|_| unavailable())?
            != *event_signature
    {
        return Err(unavailable());
    }
    let topics = log
        .topics
        .iter()
        .cloned()
        .map(Value::String)
        .collect::<Vec<_>>();
    validate_event_payload(
        &binding.canonical_abi,
        event_signature,
        &topics,
        &Value::String(log.data.clone()),
    )
    .map_err(|_| unavailable())?;
    let missing_input = Cell::new(false);
    let decision = evaluate_event_visibility(
        policy.current_policies,
        policy.required_facts,
        &VisibilityRequest {
            selector: &resource.selector,
            mode: policy.mode,
            subject: &VisibilitySubject::Principal {
                principal_id: policy.principal_id.to_owned(),
            },
            purpose: EVENT_READ_PURPOSE,
            roles: policy.active_roles,
        },
        &EventRecord {
            block_number: canonical.block_height,
            topics: &log.topics,
        },
        |fact| match condition(fact, log) {
            Ok(allowed) => allowed,
            Err(_) => {
                missing_input.set(true);
                false
            }
        },
    );
    if missing_input.get() {
        return Err(unavailable());
    }
    let decision = match decision {
        Err(RuntimeError::Denied) => return Ok(None),
        other => other?,
    };
    if !decision
        .dimensions
        .contains(&VisibilityDimension::Existence)
        || !decision.dimensions.contains(&VisibilityDimension::Metadata)
    {
        return Ok(None);
    }
    let PublicAbiItem::Event { name, .. } =
        explorer_abi_event(&binding.canonical_abi, event_signature).map_err(|_| unavailable())?
    else {
        return Err(unavailable());
    };
    Ok(Some(VisibleHistoricalEvent {
        address: log.address.clone(),
        name,
    }))
}

/// Accept a canonical, complete receipt from the approved chain owner. The
/// resolver supplies the exact historical binding and current authority, or
/// returns a proven policy miss. Unavailable policy or source state fails the
/// entire result. Only event name and emitter can leave this function.
pub(super) fn project_historical_receipt(
    canonical: &CanonicalTransaction<'_>,
    parent: TransactionAccess,
    receipt: &Value,
    project: impl Fn(&EventLog) -> RuntimeResult<Option<VisibleHistoricalEvent>>,
) -> RuntimeResult<Option<Vec<VisibleHistoricalEvent>>> {
    match parent {
        TransactionAccess::Allowed => {}
        TransactionAccess::Hidden => return Ok(None),
        TransactionAccess::WalletRequired | TransactionAccess::Unavailable => {
            return Err(unavailable());
        }
    }
    let receipt_field = |field: &str| {
        receipt
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(unavailable)
    };
    if receipt_field("transactionHash")? != canonical.transaction_hash
        || receipt_field("blockHash")? != canonical.block_hash
        || quantity(receipt_field("blockNumber")?)? != canonical.block_height
        || quantity(receipt_field("transactionIndex")?)? != canonical.transaction_index
    {
        return Err(unavailable());
    }
    let raw = receipt
        .get("logs")
        .and_then(Value::as_array)
        .filter(|logs| logs.len() <= MAX_EVENT_READ_LOGS)
        .ok_or_else(unavailable)?;
    let mut results = Vec::new();
    // Ethereum assigns consecutive block-wide log indices within one
    // receipt. A gap is an incomplete source result, before any filtering.
    let mut previous = None;
    for value in raw {
        let log: EventLog = serde_json::from_value(value.clone()).map_err(|_| unavailable())?;
        log.validate_receipt_log()?;
        let index = quantity(&log.log_index)?;
        if log.removed
            || quantity(&log.block_number)? != canonical.block_height
            || log.block_hash != canonical.block_hash
            || log.transaction_hash != canonical.transaction_hash
            || quantity(&log.transaction_index)? != canonical.transaction_index
            || previous.is_some_and(|previous: u64| previous.checked_add(1) != Some(index))
        {
            return Err(unavailable());
        }
        previous = Some(index);
        if !log.topics.is_empty()
            && let Some(event) = project(&log)?
        {
            results.push(event);
        }
    }
    Ok(Some(results))
}
