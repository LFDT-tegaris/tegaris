//! Exact-block HTTP event reads preserve the original proof and parameters.
use super::*;
use pc_policy_core::{
    event_stream::{LogSelector, record::quantity},
    visibility_policy::AdmittedVisibilityResource,
};
use pc_runtime_types::{RequestClass, VisibilityRead, VisibilityReadQuery, event::EventOperation};

impl DecodedProtectedRequest {
    pub(crate) fn decode_event_logs(
        body: &[u8],
        resources: &[AdmittedVisibilityResource],
        limits: RequestDecodeLimits<'_>,
        received_at_ms: u64,
        authority: Option<&openpc_multi_rpc::read_block_authority::ReadBlockAuthority>,
    ) -> RuntimeResult<Option<Self>> {
        let envelope = strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        if envelope["method"] != pc_runtime_types::event::LOGS_METHOD {
            return Ok(None);
        }
        if received_at_ms == 0
            || !(1..=60_000).contains(&limits.timeout_ms)
            || !(1..=16 * 1024 * 1024).contains(&limits.maximum_response_bytes)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let params = envelope["params"]
            .as_array()
            .filter(|params| params.len() == 1)
            .ok_or(RuntimeError::InvalidInput)?;
        let filter = params[0].as_object().ok_or(RuntimeError::InvalidInput)?;
        if filter
            .keys()
            .any(|key| !matches!(key.as_str(), "address" | "topics" | "fromBlock" | "toBlock"))
        {
            return Err(RuntimeError::InvalidInput);
        }
        let from = quantity(
            filter
                .get("fromBlock")
                .and_then(Value::as_str)
                .ok_or(RuntimeError::InvalidInput)?,
        )?;
        let to = quantity(
            filter
                .get("toBlock")
                .and_then(Value::as_str)
                .ok_or(RuntimeError::InvalidInput)?,
        )?;
        if from != to {
            return Err(RuntimeError::InvalidInput);
        }
        authority
            .ok_or(RuntimeError::InvalidAuthorization)?
            .require_number(from)?;
        let mut selected = serde_json::Map::new();
        for key in ["address", "topics"] {
            if let Some(value) = filter.get(key) {
                selected.insert(key.into(), value.clone());
            }
        }
        let selector = serde_json::from_value::<LogSelector>(Value::Object(selected))
            .map_err(|_| RuntimeError::InvalidInput)?
            .normalize()?;
        let (binding_id, binding_digest) =
            super::event_stream::resolve_event_binding(resources, &selector)?;
        let mut request = RuntimeRequest {
            request_id: request_id(&envelope["id"])?,
            method: pc_runtime_types::event::LOGS_METHOD.into(),
            params_digest: Digest::of(
                openpc_multi_rpc::rfc8785_canonical_bytes(&envelope["params"])
                    .map_err(|_| RuntimeError::InvalidInput)?,
            ),
            transport: Transport::Http,
            batch_index: 0,
            request_digest: Digest::of([]),
            class: RequestClass::Read,
            received_at_ms,
            deadline_at_ms: received_at_ms
                .checked_add(limits.timeout_ms)
                .ok_or(RuntimeError::InvalidInput)?,
            response_budget_bytes: limits.maximum_response_bytes,
            invocation: None,
            deployment: None,
            visibility: Some(VisibilityRead {
                runtime_binding_id: binding_id,
                binding_digest,
                block_number: from,
                query: VisibilityReadQuery::Events {
                    operation: EventOperation::Read,
                    topics: selector
                        .topics
                        .into_iter()
                        .map(|filter| filter.map(|filter| filter.words().to_vec()))
                        .collect(),
                    to_block_number: to,
                    record: None,
                },
            }),
        };
        request.request_digest = request.computed_digest()?;
        Ok(Some(Self {
            request,
            body: body.to_vec(),
            signed_transaction: None,
            deployment: None,
        }))
    }
}

impl DecodedProtectedRequest {
    /// Internal projection under one already-authenticated original body. This
    /// never creates a signature or changes the retained body used by Identity.
    pub(crate) fn event_partition(
        body: &[u8],
        binding: &super::EventBinding,
        block: u64,
        parent_trace: &crate::RequestTraceId,
        received_at_ms: u64,
        limits: RequestDecodeLimits<'_>,
    ) -> RuntimeResult<Self> {
        let envelope = strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        let intent = Digest::of(pc_runtime_types::canonical_bytes(&(
            "openpc:event-read-partition:v1",
            parent_trace.as_str(),
            Digest::of(body),
            &envelope["params"],
            binding.id(),
            binding.digest(),
            block,
        ))?);
        Self::event_read_projection(body, binding, block, block, intent, received_at_ms, limits)
    }

    /// A private metadata acquisition intent, not an executable block read. Its
    /// interval is only a potential selector envelope until source pins exist;
    /// the independently domain-bound exchange cannot dispatch event logs.
    pub(crate) fn event_acquisition(
        body: &[u8],
        binding: &super::EventBinding,
        exchange: &openpc_multi_rpc::event_query::EventQueryExchange,
        parent_trace: &crate::RequestTraceId,
        received_at_ms: u64,
        limits: RequestDecodeLimits<'_>,
    ) -> RuntimeResult<Self> {
        use pc_policy_core::event_stream::query::{BlockQuery, BlockSelector, EventLogQuery};
        let envelope = strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        let query = EventLogQuery::parse(&envelope["params"][0])?;
        let (from, to) = match query.blocks {
            BlockQuery::Range {
                from: BlockSelector::Number(from),
                to: BlockSelector::Number(to),
            } => (from, to),
            _ => (0, u64::MAX),
        };
        let intent = exchange.intent_digest(
            parent_trace.as_str(),
            &Digest::of(body),
            binding.id(),
            binding.digest(),
        )?;
        Self::event_read_projection(body, binding, from, to, intent, received_at_ms, limits)
    }

    fn event_read_projection(
        body: &[u8],
        binding: &super::EventBinding,
        from: u64,
        to: u64,
        intent: Digest,
        received_at_ms: u64,
        limits: RequestDecodeLimits<'_>,
    ) -> RuntimeResult<Self> {
        let envelope = strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        if envelope["method"] != pc_runtime_types::event::LOGS_METHOD
            || envelope["params"]
                .as_array()
                .is_none_or(|params| params.len() != 1)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let query =
            pc_policy_core::event_stream::query::EventLogQuery::parse(&envelope["params"][0])?;
        if !query.selector.matches_address(binding.address()) {
            return Err(RuntimeError::Denied);
        }
        let mut request = RuntimeRequest {
            request_id: request_id(&envelope["id"])?,
            method: pc_runtime_types::event::LOGS_METHOD.into(),
            params_digest: intent,
            transport: Transport::Http,
            batch_index: 0,
            request_digest: Digest::of([]),
            class: RequestClass::Read,
            received_at_ms,
            deadline_at_ms: received_at_ms
                .checked_add(limits.timeout_ms)
                .ok_or(RuntimeError::InvalidInput)?,
            response_budget_bytes: limits.maximum_response_bytes,
            invocation: None,
            deployment: None,
            visibility: Some(VisibilityRead {
                runtime_binding_id: binding.id().into(),
                binding_digest: binding.digest().clone(),
                block_number: from,
                query: VisibilityReadQuery::Events {
                    operation: EventOperation::Read,
                    topics: query
                        .selector
                        .topics
                        .into_iter()
                        .map(|filter| filter.map(|filter| filter.words().to_vec()))
                        .collect(),
                    to_block_number: to,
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
