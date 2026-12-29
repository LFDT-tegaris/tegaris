//! Strict WS command decoding against installed immutable ABI/binding resources.
use super::*;
use pc_policy_core::{
    event_stream::{LOGS_SUBSCRIPTION, LogSelector, SUBSCRIBE_METHOD},
    visibility_policy::{AdmittedVisibilityResource, VisibilitySelector},
};
use pc_runtime_types::{RequestClass, VisibilityRead, VisibilityReadQuery, event::EventOperation};
use std::collections::BTreeMap;

impl DecodedProtectedRequest {
    pub(crate) fn event_record_request(
        &self,
        log: &pc_policy_core::event_stream::record::EventLog,
        socket_id: &[u8; 32],
        timeout_ms: u64,
        now_ms: u64,
    ) -> RuntimeResult<Self> {
        if !(1..=60_000).contains(&timeout_ms) {
            return Err(RuntimeError::InvalidInput);
        }
        let mut request = self.request.clone();
        let read = request
            .visibility
            .as_mut()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let VisibilityReadQuery::Events {
            operation: EventOperation::Subscribe,
            topics,
            record: None,
            ..
        } = &read.query
        else {
            return Err(RuntimeError::InvalidAuthorization);
        };
        let reference = log.reference()?;
        read.block_number = pc_policy_core::event_stream::record::quantity(&log.block_number)?;
        read.query = VisibilityReadQuery::Events {
            operation: EventOperation::Subscribe,
            topics: topics.clone(),
            to_block_number: read.block_number,
            record: Some(reference.clone()),
        };
        request.request_id = serde_json::to_string(&uuid::Uuid::now_v7().to_string())
            .map_err(|_| RuntimeError::InvalidInput)?;
        request.params_digest = Digest::of(pc_policy_core::pc_cbor_1(&(
            pc_runtime_types::event::RECORD_RELEASE_DOMAIN,
            socket_id,
            &self.request.request_digest,
            reference,
        )));
        request.received_at_ms = now_ms;
        request.deadline_at_ms = now_ms
            .checked_add(timeout_ms)
            .ok_or(RuntimeError::InvalidInput)?;
        request.request_digest = request.computed_digest()?;
        Ok(Self {
            request,
            body: self.body.clone(),
            signed_transaction: None,
            deployment: None,
        })
    }

    pub(crate) fn event_unsubscribe_request(
        &self,
        body: &[u8],
        limits: RequestDecodeLimits<'_>,
        now_ms: u64,
    ) -> RuntimeResult<Self> {
        let envelope = strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        let params = envelope["params"]
            .as_array()
            .filter(|params| params.len() == 1)
            .ok_or(RuntimeError::InvalidInput)?;
        if envelope["method"] != pc_policy_core::event_stream::UNSUBSCRIBE_METHOD
            || !params[0]
                .as_str()
                .is_some_and(pc_policy_core::event_stream::is_subscription_id)
            || !(1..=60_000).contains(&limits.timeout_ms)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let mut request = self.request.clone();
        let read = request
            .visibility
            .as_mut()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let VisibilityReadQuery::Events {
            operation: EventOperation::Subscribe,
            topics,
            record: None,
            ..
        } = &read.query
        else {
            return Err(RuntimeError::InvalidAuthorization);
        };
        read.query = VisibilityReadQuery::Events {
            operation: EventOperation::Unsubscribe,
            topics: topics.clone(),
            to_block_number: u64::MAX,
            record: None,
        };
        read.block_number = 0;
        request.method = pc_policy_core::event_stream::UNSUBSCRIBE_METHOD.into();
        request.request_id = request_id(&envelope["id"])?;
        request.params_digest = Digest::of(
            openpc_multi_rpc::rfc8785_canonical_bytes(&envelope["params"])
                .map_err(|_| RuntimeError::InvalidInput)?,
        );
        request.received_at_ms = now_ms;
        request.deadline_at_ms = now_ms
            .checked_add(limits.timeout_ms)
            .ok_or(RuntimeError::InvalidInput)?;
        request.request_digest = request.computed_digest()?;
        Ok(Self {
            request,
            body: body.to_vec(),
            signed_transaction: None,
            deployment: None,
        })
    }

    pub(crate) fn decode_event_subscription(
        body: &[u8],
        resources: &[AdmittedVisibilityResource],
        limits: RequestDecodeLimits<'_>,
        received_at_ms: u64,
    ) -> RuntimeResult<Self> {
        let envelope = strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        if envelope["method"] != SUBSCRIBE_METHOD
            || received_at_ms == 0
            || !(1..=60_000).contains(&limits.timeout_ms)
            || !(1..=16 * 1024 * 1024).contains(&limits.maximum_response_bytes)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let params = envelope["params"]
            .as_array()
            .filter(|params| params.len() == 2 && params[0] == LOGS_SUBSCRIPTION)
            .ok_or(RuntimeError::InvalidInput)?;
        let selector: LogSelector =
            serde_json::from_value(params[1].clone()).map_err(|_| RuntimeError::InvalidInput)?;
        let selector = selector.normalize()?;
        let bindings = resolve_event_bindings(resources, &selector)?;
        let first = bindings.first().ok_or(RuntimeError::Denied)?;
        let (binding_id, binding_digest) = (first.id().to_owned(), first.digest().clone());
        let mut request = RuntimeRequest {
            request_id: request_id(&envelope["id"])?,
            method: SUBSCRIBE_METHOD.into(),
            params_digest: Digest::of(
                openpc_multi_rpc::rfc8785_canonical_bytes(&envelope["params"])
                    .map_err(|_| RuntimeError::InvalidInput)?,
            ),
            transport: Transport::WebSocket,
            batch_index: 0,
            request_digest: Digest::of([]),
            class: RequestClass::Subscription,
            received_at_ms,
            deadline_at_ms: received_at_ms
                .checked_add(limits.timeout_ms)
                .ok_or(RuntimeError::InvalidInput)?,
            response_budget_bytes: limits.maximum_response_bytes,
            invocation: None,
            deployment: None,
            visibility: Some(VisibilityRead {
                runtime_binding_id: binding_id.clone(),
                binding_digest,
                block_number: 0,
                query: VisibilityReadQuery::Events {
                    operation: EventOperation::Subscribe,
                    topics: selector
                        .topics
                        .into_iter()
                        .map(|filter| filter.map(|filter| filter.words().to_vec()))
                        .collect(),
                    to_block_number: u64::MAX,
                    record: None,
                },
            }),
        };
        request.request_digest = request.computed_digest()?;
        Ok(Self {
            request,
            body: body.to_vec(),
            signed_transaction: None,
            deployment: None,
        })
    }
}

/// Exact installed binding selected by an authenticated filter. Construction is
/// restricted to resolution against the current installed resource catalogue.
#[derive(Clone)]
pub(crate) struct EventBinding {
    id: String,
    digest: Digest,
    address: String,
}
impl EventBinding {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn digest(&self) -> &Digest {
        &self.digest
    }
    pub(crate) fn address(&self) -> &str {
        &self.address
    }
}

impl DecodedProtectedRequest {
    pub(crate) fn event_subscription_selector(&self) -> RuntimeResult<LogSelector> {
        let value = strict_json_rpc_envelope(&self.body, self.body.len())?;
        if value["method"] != SUBSCRIBE_METHOD
            || value["params"]
                .as_array()
                .is_none_or(|params| params.len() != 2 || params[0] != LOGS_SUBSCRIPTION)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        serde_json::from_value::<LogSelector>(value["params"][1].clone())
            .map_err(|_| RuntimeError::InvalidInput)?
            .normalize()
    }

    pub(crate) fn event_binding_projection(&self, binding: &EventBinding) -> RuntimeResult<Self> {
        if !self
            .event_subscription_selector()?
            .matches_address(binding.address())
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut request = self.request.clone();
        let read = request
            .visibility
            .as_mut()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if !matches!(
            read.query,
            VisibilityReadQuery::Events {
                operation: EventOperation::Subscribe,
                ..
            }
        ) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        read.runtime_binding_id = binding.id().to_owned();
        read.binding_digest = binding.digest().clone();
        request.request_digest = request.computed_digest()?;
        Ok(Self {
            request,
            body: self.body.clone(),
            signed_transaction: None,
            deployment: None,
        })
    }
}

pub(crate) fn resolve_event_bindings(
    resources: &[AdmittedVisibilityResource],
    selector: &LogSelector,
) -> RuntimeResult<Vec<EventBinding>> {
    let mut bindings = BTreeMap::new();
    for resource in resources {
        let VisibilitySelector::Event {
            runtime_binding_id, ..
        } = &resource.selector
        else {
            continue;
        };
        let binding = resource
            .contract_binding
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        // Establish the finite address scope independently of topic matches.
        // A known address with no selected event is still a valid member of an
        // address array; partition policy evaluation proves nonapplicability.
        if !selector.matches_address(&binding.contract_address) {
            continue;
        }
        let selected = EventBinding {
            id: runtime_binding_id.clone(),
            digest: binding.digest()?,
            address: binding.contract_address.clone(),
        };
        if let Some(previous) = bindings.insert(runtime_binding_id, selected.clone()) {
            if previous.digest != selected.digest
                || !previous.address.eq_ignore_ascii_case(&selected.address)
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
    }
    if bindings.is_empty() {
        return Err(RuntimeError::Denied);
    }
    if bindings.len() > pc_policy_core::event_stream::MAX_FILTER_ADDRESSES {
        return Err(RuntimeError::BudgetExhausted);
    }
    let mut addresses = std::collections::BTreeSet::new();
    if bindings
        .values()
        .any(|binding| !addresses.insert(binding.address.to_ascii_lowercase()))
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    // Explicit addresses must all belong to this installed scope. Wildcards
    // enumerate only the finite installed catalogue, never an upstream universe.
    if let Some(addresses) = &selector.address {
        if addresses.addresses().iter().any(|address| {
            !bindings
                .values()
                .any(|binding| binding.address.eq_ignore_ascii_case(address))
        }) {
            return Err(RuntimeError::Denied);
        }
    }
    Ok(bindings.into_values().collect())
}

pub(super) fn resolve_event_binding(
    resources: &[AdmittedVisibilityResource],
    selector: &LogSelector,
) -> RuntimeResult<(String, Digest)> {
    let mut selected = resolve_event_bindings(resources, selector)?;
    if selected.len() != 1 {
        return Err(RuntimeError::Denied);
    }
    let binding = selected.remove(0);
    Ok((binding.id, binding.digest))
}
