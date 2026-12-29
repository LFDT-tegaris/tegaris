//! Finite native binding custody for one acknowledged subscription. This is
//! fixed under the PDS capability's installed generation, never client authority.
use super::*;
use pc_policy_core::event_stream::{AddressFilter, LogSelector, MAX_FILTER_ADDRESSES};

pub struct SubscriptionBinding {
    pub id: String,
    pub digest: Digest,
    pub address: String,
}

pub(super) struct SubscriptionScope {
    pub bindings: Vec<SubscriptionBinding>,
    pub selector: LogSelector,
    pub provider_body: Value,
}

impl SubscriptionScope {
    pub fn new(
        request: &RuntimeRequest,
        body: &[u8],
        mut bindings: Vec<SubscriptionBinding>,
    ) -> RuntimeResult<Self> {
        let value = openpc_multi_rpc::parse_strict_json(body, 16)
            .map_err(|_| RuntimeError::InvalidInput)?;
        let params = value["params"]
            .as_array()
            .filter(|params| {
                params.len() == 2 && params[0] == pc_policy_core::event_stream::LOGS_SUBSCRIPTION
            })
            .ok_or(RuntimeError::InvalidInput)?;
        if value.as_object().is_none_or(|object| object.len() != 4)
            || value["jsonrpc"] != "2.0"
            || value["method"] != pc_runtime_types::event::SUBSCRIBE_METHOD
            || openpc_multi_rpc::rfc8785_canonical_bytes(&value["id"])
                .map_err(|_| RuntimeError::InvalidInput)?
                != request.request_id.as_bytes()
            || request.params_digest
                != Digest::of(
                    openpc_multi_rpc::rfc8785_canonical_bytes(&value["params"])
                        .map_err(|_| RuntimeError::InvalidInput)?,
                )
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let selector = serde_json::from_value::<LogSelector>(params[1].clone())
            .map_err(|_| RuntimeError::InvalidInput)?
            .normalize()?;
        if bindings.is_empty() || bindings.len() > MAX_FILTER_ADDRESSES {
            return Err(RuntimeError::BudgetExhausted);
        }
        bindings.sort_by(|a, b| a.id.cmp(&b.id));
        let mut ids = std::collections::BTreeSet::new();
        let mut addresses = std::collections::BTreeSet::new();
        for binding in &mut bindings {
            binding.address = binding.address.to_ascii_lowercase();
            if binding.id.is_empty()
                || binding.id.len() > 160
                || !pc_policy_core::event_stream::canonical_hex(&binding.address, 20)
                || !ids.insert(binding.id.clone())
                || !addresses.insert(binding.address.clone())
                || !selector.matches_address(&binding.address)
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
        if selector.address.as_ref().is_some_and(|filter| {
            filter
                .addresses()
                .iter()
                .any(|address| !addresses.contains(address))
        }) {
            return Err(RuntimeError::Denied);
        }
        let read = intent(request)?;
        if request.method != pc_runtime_types::event::SUBSCRIBE_METHOD
            || !matches!(
                read.query,
                VisibilityReadQuery::Events {
                    operation: EventOperation::Subscribe,
                    record: None,
                    ..
                }
            )
            || !bindings.iter().any(|binding| {
                binding.id == read.runtime_binding_id && binding.digest == read.binding_digest
            })
            || pc_policy_core::event_stream::LogSelector::for_query(&read.query)?.topics
                != selector.topics
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut provider_body = value;
        provider_body["params"][1]["address"] =
            serde_json::to_value(AddressFilter::AnyOf(addresses.into_iter().collect()))
                .map_err(|_| RuntimeError::InvalidInput)?;
        Ok(Self {
            bindings,
            selector,
            provider_body,
        })
    }
}
