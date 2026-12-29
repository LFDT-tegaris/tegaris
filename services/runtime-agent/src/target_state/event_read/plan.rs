//! Complete finite acquisition custody. The expected children are constructed
//! once from authenticated scope and source pins, never from returned responses.
use super::*;
use openpc_multi_rpc::event_query::{ConfirmedEventQuery, ResolvedEventQuery};
use pc_policy_core::event_stream::{
    query::{MAX_EVENT_READ_LOGS, MAX_EVENT_READ_PARTITIONS},
    record::{EventLog, quantity},
};
use std::collections::BTreeMap;

struct Partition {
    binding: EventBinding,
    block_number: u64,
    block_hash: String,
    request: Arc<CapturedTargetRequest>,
    // Outer None means missing work, inner None means a committed policy deny.
    response: Option<Option<Vec<u8>>>,
}

pub(crate) struct PlannedEventRead {
    original: Arc<CapturedEventRead>,
    source_resolution: Digest,
    plan_digest: Digest,
    partitions: Vec<Partition>,
    response_bytes: u64,
    log_count: usize,
}

impl CapturedEventRead {
    pub(crate) fn plan(
        self: Arc<Self>,
        resolution: &ResolvedEventQuery,
        connection: &openpc_multi_rpc::provider_connection::ConnectionRecord,
        authority: &openpc_multi_rpc::read_block_authority::ReadBlockAuthority,
    ) -> RuntimeResult<PlannedEventRead> {
        resolution.require_binding(&self.query, &self.body_digest(), connection)?;
        let count = self
            .bindings
            .len()
            .checked_mul(resolution.blocks().len())
            .filter(|count| *count > 0 && *count <= MAX_EVENT_READ_PARTITIONS)
            .ok_or(RuntimeError::BudgetExhausted)?;
        let mut partitions = Vec::with_capacity(count);
        for binding in &self.bindings {
            for block in resolution.blocks() {
                partitions.push(Partition {
                    binding: binding.clone(),
                    block_number: block.number,
                    block_hash: format!("0x{}", block.hash),
                    request: self.partition(binding, block, resolution, connection, authority)?,
                    response: None,
                });
            }
        }
        let expected: Vec<_> = partitions
            .iter()
            .map(|part| {
                (
                    part.binding.id(),
                    part.binding.digest(),
                    part.block_number,
                    &part.block_hash,
                    part.request.trace().as_str(),
                    &part.request.decoded().request().request_digest,
                )
            })
            .collect();
        let plan_digest = Digest::of(pc_runtime_types::canonical_bytes(&(
            "openpc:event-read-plan:v1",
            self.trace().as_str(),
            self.body_digest(),
            self.context.capsule_digest.clone(),
            connection,
            resolution.evidence_digest(),
            self.deadline_at_ms()?,
            self.maximum_response_bytes,
            expected,
        ))?);
        Ok(PlannedEventRead {
            original: self,
            source_resolution: resolution.evidence_digest().clone(),
            plan_digest,
            partitions,
            response_bytes: 0,
            log_count: 0,
        })
    }
}

impl PlannedEventRead {
    pub(crate) fn len(&self) -> usize {
        self.partitions.len()
    }

    pub(crate) fn partition(&self, index: usize) -> RuntimeResult<Arc<CapturedTargetRequest>> {
        self.original.revalidate()?;
        let part = self
            .partitions
            .get(index)
            .ok_or(RuntimeError::InvalidInput)?;
        if part.response.is_some() {
            return Err(RuntimeError::Replay);
        }
        Ok(part.request.clone())
    }

    /// Only accepts a complete child's exact released body, or an independently
    /// committed terminal policy denial. The journal checks that relationship
    /// atomically again when the aggregate is committed.
    pub(crate) fn collect(&mut self, index: usize, body: Option<Vec<u8>>) -> RuntimeResult<()> {
        self.original.revalidate()?;
        let part = self
            .partitions
            .get_mut(index)
            .ok_or(RuntimeError::InvalidInput)?;
        if part.response.is_some() {
            return Err(RuntimeError::Replay);
        }
        let bytes = body.as_ref().map_or(0, |body| body.len() as u64);
        let total = self
            .response_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.original.maximum_response_bytes)
            .ok_or(RuntimeError::BudgetExhausted)?;
        let count = match &body {
            Some(body) => decode_logs(&self.original, part, body)?.len(),
            None => 0,
        };
        let log_count = self
            .log_count
            .checked_add(count)
            .filter(|count| *count <= MAX_EVENT_READ_LOGS)
            .ok_or(RuntimeError::BudgetExhausted)?;
        // Validate current stored child custody before retaining any response.
        let (_, record) = self
            .original
            .context
            .evidence()
            .read_for_trace(part.request.trace().as_str())?
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if record.request_digest != part.request.decoded().request().request_digest {
            return Err(RuntimeError::InvalidAuthorization);
        }
        require_child_body(&record.status, body.as_deref())?;
        part.response = Some(body);
        self.response_bytes = total;
        self.log_count = log_count;
        Ok(())
    }

    pub(crate) fn complete(
        self,
        canonical: ConfirmedEventQuery,
        connection: &openpc_multi_rpc::provider_connection::HttpConnectionSnapshot,
    ) -> RuntimeResult<Vec<u8>> {
        canonical.require_resolution(
            &self.original.query,
            &self.original.body_digest(),
            &self.source_resolution,
        )?;
        self.original.revalidate()?;
        let mut logs = BTreeMap::new();
        let mut children = Vec::with_capacity(self.partitions.len());
        let mut allowed = false;
        let mut total_logs = 0usize;
        for part in &self.partitions {
            let response = part
                .response
                .as_ref()
                .ok_or(RuntimeError::ResponseWithheld)?;
            children.push((
                part.request.trace().clone(),
                part.request.decoded().request().request_digest.clone(),
                response.as_ref().map(Digest::of),
            ));
            if let Some(body) = response {
                allowed = true;
                for log in decode_logs(&self.original, part, body)? {
                    total_logs = total_logs
                        .checked_add(1)
                        .filter(|count| *count <= MAX_EVENT_READ_LOGS)
                        .ok_or(RuntimeError::BudgetExhausted)?;
                    let order = (
                        quantity(&log.block_number)?,
                        quantity(&log.transaction_index)?,
                        quantity(&log.log_index)?,
                    );
                    if let Some(previous) = logs.insert(order, log.clone()) {
                        if previous != log {
                            return Err(RuntimeError::ResponseWithheld);
                        }
                    }
                }
            }
        }
        let envelope = crate::request_decode::strict_json_rpc_envelope(
            &self.original.body,
            MAX_EVENT_QUERY_BYTES,
        )?;
        let response = if allowed {
            let value = serde_json::json!({"jsonrpc":"2.0", "id":envelope["id"], "result":logs.into_values().collect::<Vec<_>>()});
            let body = openpc_multi_rpc::rfc8785_canonical_bytes(&value)
                .map_err(|_| RuntimeError::ResponseWithheld)?;
            if body.len() as u64 > self.original.maximum_response_bytes {
                return Err(RuntimeError::BudgetExhausted);
            }
            Some(body)
        } else {
            None
        };
        connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let record = connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let mut state = self.original.context.acquire()?;
        let mut references = BTreeMap::new();
        let mut until = state.active().expires_at_ns();
        for part in &self.partitions {
            let (next, facts, child_until) = state.fence_event_partition(&part.request, record)?;
            state = next;
            until = until.min(child_until);
            for fact in facts {
                if references
                    .insert(fact.candidate_id.clone(), fact.clone())
                    .is_some_and(|previous| previous != fact)
                {
                    return Err(RuntimeError::InvalidAuthorization);
                }
            }
        }
        // One union lease avoids competing retained transactions for shared
        // dependencies across partitions. No provider future is held here.
        let budget = self
            .original
            .deadline_at_ms()?
            .checked_sub(wall_clock_ns()? / 1_000_000)
            .filter(|remaining| *remaining > 0)
            .ok_or(RuntimeError::BudgetExhausted)?
            .min(5000);
        let required: Vec<_> = references.into_values().collect();
        let facts = state.acquire_fact_references(&required, &[], budget)?;
        for snapshot in facts.snapshots() {
            let fresh = u64::try_from(snapshot.fresh_until_ms)
                .ok()
                .and_then(|ms| ms.checked_mul(1_000_000))
                .ok_or(RuntimeError::ExpiredAuthorization)?;
            until = until.min(fresh);
        }
        facts
            .revalidate()
            .map_err(crate::fact_lease::runtime_error)?;
        connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        if wall_clock_ns()? >= until {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        canonical.require_resolution(
            &self.original.query,
            &self.original.body_digest(),
            &self.source_resolution,
        )?;
        self.original.context.evidence().complete_event_read(
            state.active(),
            self.original.trace(),
            self.original.body_digest(),
            self.plan_digest,
            &children,
            &self
                .original
                .context
                .event_data_fence
                .as_ref()
                .ok_or(RuntimeError::InvalidAuthorization)?
                .capsules()?,
            response.as_deref(),
            wall_clock_ns()?,
        )?;
        response.ok_or(RuntimeError::Denied)
    }
}

fn require_child_body(
    status: &crate::decision_evidence::DecisionEvidenceStatus,
    body: Option<&[u8]>,
) -> RuntimeResult<()> {
    use crate::decision_evidence::DecisionEvidenceStatus;
    match (status, body) {
        (
            DecisionEvidenceStatus::Released {
                pc_code,
                response_digest,
                ..
            },
            Some(body),
        ) if pc_code == pc_runtime_types::RUNTIME_SUCCESS_CODE
            && response_digest == &Digest::of(body) =>
        {
            Ok(())
        }
        (
            DecisionEvidenceStatus::Committed {
                effect: pc_runtime_types::DecisionEffect::DenyTerminal,
                pc_code,
                ..
            },
            None,
        ) if pc_code == RuntimeError::Denied.pc_code() => Ok(()),
        _ => Err(RuntimeError::InvalidAuthorization),
    }
}

fn decode_logs(
    original: &CapturedEventRead,
    part: &Partition,
    body: &[u8],
) -> RuntimeResult<Vec<EventLog>> {
    if body.len() as u64 > original.maximum_response_bytes {
        return Err(RuntimeError::BudgetExhausted);
    }
    let value = openpc_multi_rpc::parse_strict_json(body, 16)
        .map_err(|_| RuntimeError::ResponseWithheld)?;
    if value.as_object().is_none_or(|value| value.len() != 3)
        || value["jsonrpc"] != "2.0"
        || serde_json::to_string(&value["id"]).map_err(|_| RuntimeError::ResponseWithheld)?
            != part.request.decoded().request().request_id
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    let values = value["result"]
        .as_array()
        .ok_or(RuntimeError::ResponseWithheld)?;
    if values.len() > MAX_EVENT_READ_LOGS {
        return Err(RuntimeError::BudgetExhausted);
    }
    values
        .iter()
        .map(|value| {
            let log: EventLog = serde_json::from_value(value.clone())
                .map_err(|_| RuntimeError::ResponseWithheld)?;
            log.validate().map_err(|_| RuntimeError::ResponseWithheld)?;
            if log.removed
                || quantity(&log.block_number)? != part.block_number
                || log.block_hash != part.block_hash
                || !log.address.eq_ignore_ascii_case(part.binding.address())
                || !original.query.selector.matches(&log.address, &log.topics)
            {
                return Err(RuntimeError::ResponseWithheld);
            }
            Ok(log)
        })
        .collect()
}
