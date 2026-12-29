//! Whole Ethereum log validation and role-policy release shared by WS/backfill.
use super::{LogSelector, MAX_TOPIC_POSITIONS, canonical_hex};
use crate::{
    fact_condition::FactCondition, invocation::InvocationAuthorization, semantics::FactReference,
    visibility_policy::*,
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

const MAX_LOG_DATA_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    pub block_number: String,
    pub block_hash: String,
    pub transaction_hash: String,
    pub transaction_index: String,
    pub log_index: String,
    pub removed: bool,
}

pub fn quantity(value: &str) -> RuntimeResult<u64> {
    let digits = value.strip_prefix("0x").ok_or(RuntimeError::InvalidInput)?;
    if digits.is_empty()
        || digits.len() > 16
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RuntimeError::InvalidInput);
    }
    u64::from_str_radix(digits, 16).map_err(|_| RuntimeError::InvalidInput)
}

impl EventLog {
    pub fn reference(&self) -> RuntimeResult<pc_runtime_types::event::EventRecordReference> {
        self.validate()?;
        Ok(pc_runtime_types::event::EventRecordReference {
            block_hash: self.block_hash.clone(),
            transaction_hash: self.transaction_hash.clone(),
            log_index: quantity(&self.log_index)?,
            record_digest: pc_runtime_types::Digest::of(crate::pc_cbor_1(self)),
        })
    }

    pub fn validate(&self) -> RuntimeResult<()> {
        if self.topics.is_empty() {
            return Err(RuntimeError::InvalidInput);
        }
        self.validate_receipt_log()
    }

    /// A receipt can contain LOG0. Signature-based reads still use validate().
    pub fn validate_receipt_log(&self) -> RuntimeResult<()> {
        if !canonical_hex(&self.address, 20)
            || !canonical_hex(&self.block_hash, 32)
            || !canonical_hex(&self.transaction_hash, 32)
            || self.topics.len() > MAX_TOPIC_POSITIONS
            || self.topics.iter().any(|topic| !canonical_hex(topic, 32))
            || self.data.len() > 2 + MAX_LOG_DATA_BYTES * 2
            || !self.data.starts_with("0x")
            || !self.data.len().is_multiple_of(2)
            || !self.data[2..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RuntimeError::InvalidInput);
        }
        quantity(&self.block_number)?;
        quantity(&self.transaction_index)?;
        quantity(&self.log_index)?;
        Ok(())
    }

    pub fn occurrence(&self) -> RuntimeResult<(u64, &str, &str, u64)> {
        self.validate()?;
        Ok((
            quantity(&self.block_number)?,
            &self.block_hash,
            &self.transaction_hash,
            quantity(&self.log_index)?,
        ))
    }
}

pub struct EventReleaseContext<'a> {
    pub runtime_binding_id: &'a str,
    pub binding: &'a VisibilityContractBinding,
    pub resources: &'a [AdmittedVisibilityResource],
    pub policies: &'a [VisibilityPolicy],
    pub required_facts: &'a [FactReference],
    pub authorization: &'a InvocationAuthorization,
    pub selector: &'a LogSelector,
}

/// False is a genuine visibility miss on a validated complete event. A malformed
/// source, inconsistent binding or unavailable required Fact remains an error.
pub fn authorize_record(
    context: EventReleaseContext<'_>,
    log: &EventLog,
    condition: impl Fn(&FactCondition) -> RuntimeResult<bool>,
) -> RuntimeResult<bool> {
    log.validate()?;
    if !log
        .address
        .eq_ignore_ascii_case(&context.binding.contract_address)
        || !context.selector.matches(&log.address, &log.topics)
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    let signature = crate::contract_policy::event_signature_for_topic(
        &context.binding.canonical_abi,
        &log.topics[0],
    )
    .map_err(|_| RuntimeError::ResponseWithheld)?;
    crate::contract_policy::validate_event_payload(
        &context.binding.canonical_abi,
        &signature,
        &log.topics
            .iter()
            .cloned()
            .map(serde_json::Value::String)
            .collect::<Vec<_>>(),
        &serde_json::Value::String(log.data.clone()),
    )
    .map_err(|_| RuntimeError::ResponseWithheld)?;
    let mut resources = context.resources.iter().filter(|resource| {
        matches!(&resource.selector, VisibilitySelector::Event { runtime_binding_id, event_signature, .. }
            if runtime_binding_id == context.runtime_binding_id && event_signature == &signature)
    });
    let Some(resource) = resources.next() else {
        return Ok(false);
    };
    if resources.next().is_some()
        || resource.participant_id != context.authorization.participant_id
        || resource.privacy_domain_id != context.authorization.privacy_domain_id
        || resource
            .contract_binding
            .as_ref()
            .map(VisibilityContractBinding::digest)
            .transpose()?
            != Some(context.binding.digest()?)
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let unavailable = std::cell::Cell::new(false);
    let decision = evaluate_event_visibility(
        context.policies,
        context.required_facts,
        &VisibilityRequest {
            selector: &resource.selector,
            mode: VisibilityMode::Static,
            subject: &authenticated_visibility_subject(context.authorization)?,
            purpose: EVENT_READ_PURPOSE,
            roles: &context.authorization.roles,
        },
        &EventRecord {
            block_number: quantity(&log.block_number)?,
            topics: &log.topics,
        },
        |fact: &FactCondition| match condition(fact) {
            Ok(permitted) => permitted,
            Err(_) => {
                unavailable.set(true);
                false
            }
        },
    );
    if unavailable.get() {
        return Err(RuntimeError::ResponseWithheld);
    }
    match decision {
        Err(RuntimeError::Denied) => Ok(false),
        Err(error) => Err(error),
        Ok(decision) => Ok([
            VisibilityDimension::Existence,
            VisibilityDimension::Metadata,
            VisibilityDimension::Payload,
        ]
        .iter()
        .all(|dimension| decision.dimensions.contains(dimension))
            && resource
                .available_fields
                .iter()
                .all(|field| decision.fields.contains(field))),
    }
}
