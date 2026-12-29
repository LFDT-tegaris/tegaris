//! Approved per-emitter definitions. This holds contract metadata only.
use super::{read_request::prefixed_hex, transaction_access::CanonicalTransaction};
use pc_policy_core::{
    contract_policy::event_topic,
    event_stream::record::EventLog,
    visibility_policy::{AdmittedVisibilityResource, VisibilityContractBinding, VisibilitySelector},
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::Deserialize;
use std::collections::BTreeMap;
use uuid::Uuid;

/// Control signs qualified digests. The registered chain and Fact anchors
/// use the Ethereum hash form for those same genesis bytes.
pub(super) fn binding_matches_chain(
    binding: &VisibilityContractBinding,
    chain: &str,
    network: &str,
    genesis_hash: &str,
) -> bool {
    binding.chain_id == chain
        && binding.network_id == network
        && genesis_hash.strip_prefix("0x").is_some_and(|hex| {
            hex.len() == 64 && binding.genesis_digest.strip_prefix("sha256:") == Some(hex)
        })
}

const ADDRESS_BYTES: usize = 20;
const MAXIMUM_EVENT_BINDING_INTERVALS: usize = 1024;
type LogPosition = (u64, u64, u64);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventBindingInterval {
    pub address: String,
    from_block: u64,
    from_tx_index: Option<u64>,
    from_log_index: Option<u64>,
    to_block: u64,
    to_tx_index: Option<u64>,
    to_log_index: Option<u64>,
    pub binding_id: Uuid,
    pub revision: u64,
    pub abi_digest: String,
    pub retained: Option<RetainedEventBinding>,
}

/// A transfer preserves the original definition. Only the successor's
/// currently admitted Event permission can authorize this interval.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedEventBinding {
    pub participant_id: Uuid,
    pub privacy_domain_id: Uuid,
    pub transfer_id: Uuid,
    pub binding_id: Uuid,
    pub revision: u64,
}

impl EventBindingInterval {
    fn start(&self) -> LogPosition {
        (
            self.from_block,
            self.from_tx_index.unwrap_or(0),
            self.from_log_index.unwrap_or(0),
        )
    }

    fn end(&self) -> LogPosition {
        (
            self.to_block,
            self.to_tx_index.unwrap_or(u64::MAX),
            self.to_log_index.unwrap_or(u64::MAX),
        )
    }
}

#[derive(Default)]
pub struct ExplorerEventBindings {
    bindings: BTreeMap<String, Vec<EventBindingInterval>>,
}

impl ExplorerEventBindings {
    pub fn from_approved_intervals(intervals: Vec<EventBindingInterval>) -> RuntimeResult<Self> {
        let mut bindings = BTreeMap::<String, Vec<EventBindingInterval>>::new();
        if intervals.len() > MAXIMUM_EVENT_BINDING_INTERVALS {
            return Err(RuntimeError::BudgetExhausted);
        }
        for binding in intervals {
            if !prefixed_hex(&binding.address, ADDRESS_BYTES)
                || binding.start() > binding.end()
                || (binding.from_log_index.is_some() && binding.from_tx_index.is_none())
                || (binding.to_log_index.is_some() && binding.to_tx_index.is_none())
                || binding.revision == 0
                || binding
                    .abi_digest
                    .strip_prefix("sha256:")
                    .is_none_or(|hex| {
                        Digest::parse(hex).is_err()
                            || hex.bytes().any(|byte| byte.is_ascii_uppercase())
                    })
            {
                return Err(RuntimeError::InvalidInput);
            }
            bindings
                .entry(binding.address.clone())
                .or_default()
                .push(binding);
        }
        for intervals in bindings.values_mut() {
            intervals.sort_unstable_by_key(EventBindingInterval::start);
            if intervals
                .windows(2)
                .any(|pair| pair[0].end() >= pair[1].start())
            {
                return Err(RuntimeError::InvalidInput);
            }
        }
        Ok(Self { bindings })
    }

    pub(super) fn historical_event<'a>(
        &self,
        resources: impl Iterator<Item = &'a AdmittedVisibilityResource>,
        transaction: &CanonicalTransaction<'_>,
        log: &EventLog,
    ) -> RuntimeResult<Option<&'a AdmittedVisibilityResource>> {
        let error = || RuntimeError::ResponseWithheld;
        let versions = self.bindings.get(&log.address).ok_or_else(error)?;
        let (_, _, _, log_index) = log.occurrence()?;
        let position = (
            transaction.block_height,
            transaction.transaction_index,
            log_index,
        );
        let index = versions.partition_point(|entry| entry.start() <= position);
        let version = index
            .checked_sub(1)
            .and_then(|index| versions.get(index))
            .filter(|entry| position <= entry.end())
            .ok_or_else(error)?;
        let topic = log.topics.first().ok_or_else(error)?;
        let revision = version.revision.to_string();
        let id = version.binding_id.to_string();
        let mut selected = None;
        for resource in resources {
            let VisibilitySelector::Event {
                runtime_binding_id,
                binding_revision,
                abi_digest,
                event_signature,
            } = &resource.selector
            else {
                continue;
            };
            if runtime_binding_id != &id
                || binding_revision != &revision
                || resource.participant_id != transaction.participant_id
                || resource.privacy_domain_id != transaction.privacy_domain_id
            {
                continue;
            }
            let binding = resource.contract_binding.as_ref().ok_or_else(error)?;
            if abi_digest != &version.abi_digest
                || binding.contract_address != log.address
                || !binding_matches_chain(
                    binding,
                    transaction.chain_id,
                    transaction.network_id,
                    transaction.genesis_hash,
                )
                || binding.abi_digest != *abi_digest
            {
                return Err(error());
            }
            if event_topic(&binding.canonical_abi, event_signature).map_err(|_| error())? == *topic
                && selected.replace(resource).is_some()
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        Ok(selected)
    }
}
