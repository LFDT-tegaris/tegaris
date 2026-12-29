//! Genuine unsigned-call observation at a selected certified canonical block.
//! Trace queries are internal observations, never a protected eth_call dispatch.
use super::{
    observer::ObservationScope,
    unsigned_call::{UnsignedCallContextV1, UnsignedCallIntentV1},
    *,
};
use crate::{
    observation_rpc::ObservationRpc,
    provider_connection::{ConnectionLease, ConnectionRecord, now_ms},
    route_witness::{ChainAnchor, VerifiedChainAnchor},
    write_preflight::{data, hex, quantity_u64, rpc_hash},
};
use pc_runtime_types::RuntimeRequest;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::{Duration, Instant};

const HEADER_RESPONSE_BYTES: usize = 65_536;
const QUANTITY_RESPONSE_BYTES: usize = 4_096;
const CODE_RESPONSE_BYTES: usize = 2 * 24_576 + 1_024;

#[derive(Eq, PartialEq)]
struct ReadHeader {
    number: u64,
    hash: Digest,
    state_root: Digest,
    gas_limit: u64,
}

impl ReadHeader {
    fn parse(value: &Value) -> RuntimeResult<Self> {
        let gas_limit = quantity_u64(&value["gasLimit"])?;
        if gas_limit == 0 {
            return Err(RuntimeError::ResponseWithheld);
        }
        Ok(Self {
            number: quantity_u64(&value["number"])?,
            hash: header_digest(&value["hash"])?,
            state_root: header_digest(&value["stateRoot"])?,
            gas_limit,
        })
    }
}

fn response_budget(limits: TraceLimits) -> RuntimeResult<usize> {
    let trace_bytes = (limits.max_response_bytes as usize)
        .checked_mul(2)
        .ok_or(RuntimeError::BudgetExhausted)?;
    let code_bytes = CODE_RESPONSE_BYTES
        .min(limits.max_response_bytes as usize)
        .checked_mul(usize::from(limits.max_frames) * 2)
        .ok_or(RuntimeError::BudgetExhausted)?;
    trace_bytes
        .checked_add(code_bytes)
        .and_then(|value| value.checked_add(6 * HEADER_RESPONSE_BYTES))
        .and_then(|value| value.checked_add(QUANTITY_RESPONSE_BYTES))
        .ok_or(RuntimeError::BudgetExhausted)
}

async fn bounded_rpc(
    observer: &mut ObservationRpc<'_>,
    method: &str,
    params: Value,
    limit: usize,
    remaining: &mut usize,
) -> RuntimeResult<Value> {
    let value = observer
        .rpc_with_response_budget(method, params, limit, remaining)
        .await?;
    (observer.revalidate)()?;
    if Instant::now() >= observer.deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    Ok(value)
}

// Reserve the worst case before dispatch. Charge only received bytes.
// The ordered group owns exchange indices independently of completion order.
async fn read_group<const N: usize>(
    observer: &mut ObservationRpc<'_>,
    calls: [(&'static str, Value, usize, u32); N],
    remaining: &mut usize,
) -> RuntimeResult<[Value; N]> {
    let values = read_batch(observer, Vec::from(calls), remaining).await?;
    values
        .try_into()
        .map_err(|_| RuntimeError::RuntimeUnavailable)
}

async fn read_batch(
    observer: &mut ObservationRpc<'_>,
    calls: Vec<(&'static str, Value, usize, u32)>,
    remaining: &mut usize,
) -> RuntimeResult<Vec<Value>> {
    calls.iter().try_fold(*remaining, |n, call| {
        n.checked_sub(call.2).ok_or(RuntimeError::BudgetExhausted)
    })?;
    let values = observer.exchange_group(calls).await?;
    (observer.revalidate)()?;
    if Instant::now() >= observer.deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    values
        .into_iter()
        .map(|(value, size)| {
            *remaining = remaining
                .checked_sub(size)
                .ok_or(RuntimeError::BudgetExhausted)?;
            Ok(value)
        })
        .collect()
}

/// Only live pinned RPC acquisition can construct the signer's input. Retained
/// discovery plans, uploaded headers and historical receipts cannot recreate it.
pub struct ObservedReadAnchor {
    connection: ConnectionRecord,
    request_digest: Digest,
    intent: UnsignedCallIntentV1,
    block_number: u64,
    block_hash: Digest,
    state_root: Digest,
    gas_limit: u64,
    observed_at_ns: u64,
    valid_until_ms: u64,
    deadline: Instant,
    limits: Option<TraceLimits>,
    acquisition_deadline: Instant,
    remaining_response_bytes: usize,
    exchanges: Vec<(Digest, Digest)>,
}

impl ObservedReadAnchor {
    pub fn validate_request(
        &self,
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
    ) -> RuntimeResult<()> {
        request.validate_digest()?;
        if &self.connection != connection || self.request_digest != request.request_digest {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }

    pub fn chain_anchor(
        &self,
        chain_environment_id: &str,
        canonical_generation: u64,
    ) -> RuntimeResult<ChainAnchor> {
        if chain_environment_id.is_empty() || canonical_generation == 0 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        if Instant::now() >= self.deadline
            || now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)? >= self.valid_until_ms
        {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(ChainAnchor {
            chain_environment_id: chain_environment_id.into(),
            chain_id: self.intent.chain_id(),
            block_number: self.block_number,
            block_hash: self.block_hash.clone(),
            state_root: self.state_root.clone(),
            canonical_generation,
            observed_at_ns: self.observed_at_ns,
        })
    }

    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }

    fn require_certified(
        &self,
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
        anchor: &VerifiedChainAnchor,
        limits: TraceLimits,
    ) -> RuntimeResult<()> {
        if &self.connection != connection
            || self.request_digest != request.request_digest
            || self.limits != Some(limits)
            || !(3..=4).contains(&self.exchanges.len())
            || self.chain_anchor(
                &anchor.anchor().chain_environment_id,
                anchor.anchor().canonical_generation,
            )? != *anchor.anchor()
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.intent.require_anchor(anchor.anchor())
    }
}

fn header_digest(value: &Value) -> RuntimeResult<Digest> {
    let bytes = data(value, 32)?;
    if bytes.len() != 32 {
        return Err(RuntimeError::ResponseWithheld);
    }
    Digest::parse(&hex(&bytes)[2..])
}

pub async fn select_unsigned_anchor(
    connection: &ConnectionLease,
    request: &RuntimeRequest,
    public_params: &Value,
    limits: Option<TraceLimits>,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<ObservedReadAnchor> {
    if let Some(limits) = limits {
        limits.validate()?;
    }
    let intent = UnsignedCallIntentV1::capture(request, public_params)?;
    let record = connection
        .record()
        .map_err(|_| RuntimeError::GenerationMismatch)?
        .clone();
    let started = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let monotonic_remaining = u64::try_from(
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis(),
    )
    .map_err(|_| RuntimeError::InvalidInput)?;
    let valid_until_ms = request.deadline_at_ms.min(record.valid_until_ms).min(
        started
            .checked_add(monotonic_remaining)
            .ok_or(RuntimeError::InvalidInput)?,
    );
    if started >= valid_until_ms || Instant::now() >= deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    let deadline = deadline.min(Instant::now() + Duration::from_millis(valid_until_ms - started));
    // Plain reads need only chain, genesis and at most two header lookups.
    // An anchor without trace limits cannot be reused for trace acquisition.
    let (acquisition_deadline, mut remaining) = match limits {
        Some(limits) => (
            deadline.min(Instant::now() + Duration::from_millis(limits.timeout_ms.into())),
            response_budget(limits)?,
        ),
        None => (
            deadline,
            QUANTITY_RESPONSE_BYTES + 3 * HEADER_RESPONSE_BYTES,
        ),
    };
    let mut observer = ObservationRpc {
        connection,
        request_digest: &request.request_digest,
        deadline: acquisition_deadline,
        revalidate,
        exchanges: Vec::with_capacity(4),
        maximum_calls: 4,
        maximum_depth: 8,
        purpose: "cigl-eth-call-anchor",
    };
    let (method, params) = intent.block_lookup();
    let transport = connection
        .connection()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let hint = transport.read_hint.as_ref().filter(|(number, hash, _)| {
        method == "eth_getBlockByHash" && intent.require_selected_block(*number, hash).is_ok()
    });
    let (lookup, params) = if let Some((number, _, _)) = hint {
        (
            "eth_getBlockByNumber",
            json!([format!("0x{number:x}"), false]),
        )
    } else {
        (method, params)
    };
    let [chain, genesis, header] = read_group(
        &mut observer,
        [
            ("eth_chainId", json!([]), QUANTITY_RESPONSE_BYTES, 8),
            (
                "eth_getBlockByNumber",
                json!(["0x0", false]),
                HEADER_RESPONSE_BYTES,
                8,
            ),
            (lookup, params, HEADER_RESPONSE_BYTES, 8),
        ],
        &mut remaining,
    )
    .await?;
    let invocation = request.invocation.as_ref().ok_or(RuntimeError::Denied)?;
    if quantity_u64(&chain)? != intent.chain_id()
        || header_digest(&genesis["hash"])? != invocation.genesis_digest
        || quantity_u64(&genesis["number"])? != 0
    {
        return Err(RuntimeError::InvalidDigest);
    }
    let header = ReadHeader::parse(&header)?;
    let block_number = header.number;
    let observed_at_ns = now_ms()
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .checked_mul(1_000_000)
        .ok_or(RuntimeError::InvalidInput)?;
    if hint.is_some_and(|(number, hash, _)| *number == block_number && hash != &header.hash) {
        return Err(RuntimeError::ReadReorg);
    }
    intent.require_selected_block(block_number, &header.hash)?;
    let gas_limit = header.gas_limit;
    if let Some((number, hash, root)) = hint {
        if *number != header.number || hash != &header.hash || root != &header.state_root {
            return Err(RuntimeError::GenerationMismatch);
        }
    } else if lookup == "eth_getBlockByHash" {
        let canonical = bounded_rpc(
            &mut observer,
            "eth_getBlockByNumber",
            json!([format!("0x{block_number:x}"), false]),
            HEADER_RESPONSE_BYTES,
            &mut remaining,
        )
        .await?;
        let canonical = ReadHeader::parse(&canonical)?;
        if canonical.number == block_number && canonical.hash != header.hash {
            return Err(RuntimeError::ReadReorg);
        }
        if canonical != header {
            return Err(RuntimeError::ResponseWithheld);
        }
    }
    revalidate()?;
    Ok(ObservedReadAnchor {
        connection: record,
        request_digest: request.request_digest.clone(),
        intent,
        block_number,
        block_hash: header.hash,
        state_root: header.state_root,
        gas_limit,
        observed_at_ns,
        valid_until_ms,
        deadline,
        limits,
        acquisition_deadline,
        remaining_response_bytes: remaining,
        exchanges: observer.exchanges,
    })
}

/// Acquisition-only evidence. It cannot be deserialized from a caller's trace
/// or recreated from a durable analysis document/receipt.
pub struct ObservedReadCiglTrace {
    connection: ConnectionRecord,
    context: UnsignedCallContextV1,
    profile_digest: Digest,
    route_witness_set_digest: Digest,
    completed_at_ms: u64,
    valid_until_ms: u64,
    exchanges: Vec<(Digest, Digest)>,
    trace: CrossCheckedTrace,
    code_observations: BTreeMap<[u8; 20], Digest>,
    deadline: Instant,
    remaining_response_bytes: usize,
    response_check_started: AtomicBool,
}

/// Successful post-response canonicality observation. This is neither a
/// permission nor a serialized receipt; final release still holds live owners.
pub struct ObservedReadResponseAnchor {
    observation_digest: Digest,
    context_digest: Digest,
    exchange: (Digest, Digest),
    checked_at_ms: u64,
    valid_until_ms: u64,
}

impl ObservedReadResponseAnchor {
    pub fn digest(&self) -> RuntimeResult<Digest> {
        canonical_bytes(&(
            "openpc:cigl-eth-call-response-anchor:v1",
            &self.observation_digest,
            &self.context_digest,
            &self.exchange,
            self.checked_at_ms,
            self.valid_until_ms,
        ))
        .map(Digest::of)
    }

    pub fn validate(&self, observation: &ObservedReadCiglTrace, now: u64) -> RuntimeResult<()> {
        if now < self.checked_at_ms
            || now >= self.valid_until_ms
            || self.valid_until_ms != observation.valid_until_ms
            || self.observation_digest != observation.digest()?
            || self.context_digest != observation.context.digest()?
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
}

impl ObservedReadCiglTrace {
    pub fn context(&self) -> &UnsignedCallContextV1 {
        &self.context
    }
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
    pub fn trace(&self) -> &CrossCheckedTrace {
        &self.trace
    }
    pub fn code_digest(&self, address: &[u8; 20]) -> RuntimeResult<&Digest> {
        self.code_observations
            .get(address)
            .ok_or(RuntimeError::GenerationMismatch)
    }
    pub fn digest(&self) -> RuntimeResult<Digest> {
        canonical_bytes(&(
            "openpc:cigl-eth-call-observation:v1",
            &self.connection,
            self.context.digest()?,
            &self.profile_digest,
            &self.route_witness_set_digest,
            self.completed_at_ms,
            self.valid_until_ms,
            &self.exchanges,
            self.trace.inspection.summaries()?,
            &self.trace.inspection.limits,
            self.code_observations.iter().collect::<Vec<_>>(),
        ))
        .map(Digest::of)
    }
    pub fn validate(
        &self,
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
        anchor: &VerifiedChainAnchor,
        scope: &ObservationScope<'_>,
        now: u64,
    ) -> RuntimeResult<()> {
        if now >= request.deadline_at_ms {
            return Err(RuntimeError::BudgetExhausted);
        }
        if &self.connection != connection
            || &self.profile_digest != scope.profile_digest
            || &self.route_witness_set_digest != scope.route_witness_set_digest
            || now < self.completed_at_ms
            || now >= self.valid_until_ms
            || Instant::now() >= self.deadline
            || self.trace.steps() == 0
            || !(6..=7).contains(
                &self
                    .exchanges
                    .len()
                    .saturating_sub(self.code_observations.len()),
            )
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.context.validate(
            request,
            anchor,
            now.checked_mul(1_000_000)
                .ok_or(RuntimeError::InvalidInput)?,
        )
    }
    /// Compare the actual protected result before filtering or disclosure.
    /// The existing parser binds root output to unprefixed lowercase hex text;
    /// hashing decoded bytes or the prefixed RPC string would be a different
    /// encoding and must not be substituted at this boundary.
    pub fn require_result(&self, result: &Value) -> RuntimeResult<()> {
        let root = self
            .trace
            .inspection
            .frames
            .first()
            .ok_or(RuntimeError::ResponseWithheld)?;
        require_output_digest(result, &root.output_hex_digest)
    }

    /// A single bounded query follows the protected call. Failure consumes
    /// this attempt and withholds the response; it never permits a retry send.
    pub async fn check_response_canonicality(
        &self,
        connection: &ConnectionLease,
        request: &RuntimeRequest,
        anchor: &VerifiedChainAnchor,
        scope: &ObservationScope<'_>,
        revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
    ) -> RuntimeResult<ObservedReadResponseAnchor> {
        let now = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let record = connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        self.validate(record, request, anchor, scope, now)?;
        if self
            .response_check_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut remaining = self.remaining_response_bytes;
        let mut observer = ObservationRpc {
            connection,
            request_digest: &request.request_digest,
            deadline: self.deadline,
            revalidate,
            exchanges: Vec::with_capacity(1),
            maximum_calls: 1,
            maximum_depth: 8,
            purpose: "cigl-eth-call-response-anchor",
        };
        let header = bounded_rpc(
            &mut observer,
            "eth_getBlockByNumber",
            json!([format!("0x{:x}", anchor.anchor().block_number), false]),
            HEADER_RESPONSE_BYTES,
            &mut remaining,
        )
        .await?;
        if selected_header(&header, anchor.anchor())? != self.context.gas_limit() {
            return Err(RuntimeError::GenerationMismatch);
        }
        let checked_at_ms = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
        self.validate(record, request, anchor, scope, checked_at_ms)?;
        let proof = ObservedReadResponseAnchor {
            observation_digest: self.digest()?,
            context_digest: self.context.digest()?,
            exchange: observer
                .exchanges
                .pop()
                .ok_or(RuntimeError::ResponseWithheld)?,
            checked_at_ms,
            valid_until_ms: self.valid_until_ms,
        };
        proof.validate(self, checked_at_ms)?;
        eprintln!(
            "{}",
            json!({"event":"native_read_response_anchor_observed",
            "request_digest":request.request_digest, "context_digest":proof.context_digest,
            "observation_digest":proof.observation_digest, "response_anchor_digest":proof.digest()?, "block_hash":rpc_hash(&anchor.anchor().block_hash),
            "provider_id":record.provider_id, "endpoint_id":record.endpoint_id})
        );
        Ok(proof)
    }
}

fn require_output_digest(result: &Value, expected: &Digest) -> RuntimeResult<()> {
    let bytes = data(result, 16 * 1024 * 1024)?;
    if Digest::of(&hex(&bytes)[2..]) != *expected {
        return Err(RuntimeError::ResponseWithheld);
    }
    Ok(())
}

/// The number is the *selected* block, including historical selections. Never
/// compare against `latest`: an advancing public chain is not a reorg of this
/// certified anchor. Its current canonical mapping is checked before and after
/// traces/code reads on the same qualified provider connection.
fn selected_header(value: &Value, anchor: &ChainAnchor) -> RuntimeResult<u64> {
    let header = ReadHeader::parse(value)?;
    if header.number != anchor.block_number
        || (header.hash == anchor.block_hash && header.state_root != anchor.state_root)
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    if header.hash != anchor.block_hash {
        return Err(RuntimeError::ReadReorg);
    }
    Ok(header.gas_limit)
}

#[allow(clippy::too_many_arguments)]
pub async fn observe_unsigned(
    connection: &ConnectionLease,
    request: &RuntimeRequest,
    selected: ObservedReadAnchor,
    anchor: &VerifiedChainAnchor,
    scope: &ObservationScope<'_>,
    limits: TraceLimits,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<ObservedReadCiglTrace> {
    limits.validate()?;
    revalidate()?;
    let record = connection
        .record()
        .map_err(|_| RuntimeError::GenerationMismatch)?
        .clone();
    selected.require_certified(&record, request, anchor, limits)?;
    let started = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let valid_until_ms = selected
        .valid_until_ms
        .min(anchor.valid_until_ns() / 1_000_000);
    if started >= valid_until_ms
        || scope.profile_digest == &Digest::of([])
        || scope.route_witness_set_digest == &Digest::of([])
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    anchor.revalidate_time(
        started
            .checked_mul(1_000_000)
            .ok_or(RuntimeError::InvalidInput)?,
    )?;
    let deadline = deadline
        .min(selected.deadline)
        .min(Instant::now() + Duration::from_millis(valid_until_ms - started));
    let anchor_exchanges = selected.exchanges.len();
    let mut remaining = selected.remaining_response_bytes;
    let mut observer = ObservationRpc {
        connection,
        request_digest: &request.request_digest,
        deadline: deadline.min(selected.acquisition_deadline),
        revalidate,
        exchanges: selected.exchanges,
        maximum_calls: anchor_exchanges + 3 + usize::from(limits.max_frames) * 2,
        maximum_depth: limits.json_depth()?,
        purpose: "cigl-eth-call",
    };
    let selected_number = json!([format!("0x{:x}", anchor.anchor().block_number), false]);
    // require_certified has bound the live canonical header to this signed route.
    let gas_limit = selected.gas_limit;
    let context = UnsignedCallContextV1::capture(selected.intent, request, anchor, gas_limit)?;
    let call_params = context.params();
    let timeout = format!(
        "{}ms",
        observer
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1)
    );
    let limit = limits.max_response_bytes as usize;
    let [value, opcodes] = read_group(
        &mut observer,
        [
            (
                "debug_traceCall",
                json!([call_params[0],call_params[1],{"tracer":"callTracer","timeout":timeout,
            "tracerConfig":{"onlyTopCall":false,"withLog":false}}]),
                limit,
                limits.json_depth()?,
            ),
            (
                "debug_traceCall",
                json!([call_params[0],call_params[1],{"timeout":timeout,"enableMemory":false,
            "disableStack":true,"disableStorage":true,"enableReturnData":false,"limit":0}]),
                limit,
                8,
            ),
        ],
        &mut remaining,
    )
    .await?;
    let inspection = TraceInspection {
        trace_digest: observer
            .exchanges
            .get(anchor_exchanges)
            .ok_or(RuntimeError::ResponseWithheld)?
            .1
            .clone(),
        limits,
        frames: geth::inspect(&value, &context.trace_root(), limits)?,
    };
    drop(value);
    if inspection.frames.first().is_none_or(|root| root.failed) {
        return Err(RuntimeError::ResponseWithheld);
    }
    observer.maximum_depth = 8;
    let steps = opcodes::inspect(&inspection, &opcodes)?;
    drop(opcodes);
    if steps == 0 {
        return Err(RuntimeError::ResponseWithheld);
    }
    let trace = CrossCheckedTrace {
        inspection,
        steps,
        opcode_digest: observer
            .exchanges
            .last()
            .ok_or(RuntimeError::ResponseWithheld)?
            .1
            .clone(),
    };
    let addresses: BTreeSet<_> = trace
        .inspection
        .frames
        .iter()
        .flat_map(|frame| [frame.target, frame.execution_address])
        .collect();
    let mut code_observations = BTreeMap::new();
    let addresses: Vec<_> = addresses.into_iter().collect();
    for group in addresses.chunks(4) {
        let calls = group
            .iter()
            .map(|address| {
                (
                    "eth_getCode",
                    json!([hex(address), call_params[1]]),
                    CODE_RESPONSE_BYTES.min(limit),
                    8,
                )
            })
            .collect();
        for (address, value) in group
            .iter()
            .zip(read_batch(&mut observer, calls, &mut remaining).await?)
        {
            code_observations.insert(*address, Digest::of(data(&value, 24_576)?));
        }
    }
    let header = bounded_rpc(
        &mut observer,
        "eth_getBlockByNumber",
        selected_number,
        HEADER_RESPONSE_BYTES,
        &mut remaining,
    )
    .await?;
    if selected_header(&header, anchor.anchor())? != gas_limit {
        return Err(RuntimeError::GenerationMismatch);
    }
    revalidate()?;
    let completed_at_ms = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if Instant::now() >= observer.deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    if observer.exchanges.len() != anchor_exchanges + 3 + code_observations.len() {
        return Err(RuntimeError::ResponseWithheld);
    }
    let proof = ObservedReadCiglTrace {
        connection: record,
        context,
        profile_digest: scope.profile_digest.clone(),
        route_witness_set_digest: scope.route_witness_set_digest.clone(),
        completed_at_ms,
        valid_until_ms,
        exchanges: observer.exchanges,
        trace,
        code_observations,
        deadline,
        remaining_response_bytes: remaining,
        response_check_started: AtomicBool::new(false),
    };
    proof.validate(
        connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?,
        request,
        anchor,
        scope,
        completed_at_ms,
    )?;
    let observation_digest = proof.digest()?;
    let frame_summaries = proof.trace.inspection.summaries()?;
    let frame_evidence = proof.trace.inspection.frames.iter().take(64).map(|frame| {
        Ok(json!({"ordinal":frame.ordinal, "selector":hex(frame.input.get(..4).unwrap_or(&[])),
            "target_digest":Digest::of(frame.target), "execution_address_digest":Digest::of(frame.execution_address),
            "code_digest":proof.code_digest(&frame.execution_address)?}))
    }).collect::<RuntimeResult<Vec<_>>>()?;
    eprintln!(
        "{}",
        json!({"event":"native_read_cigl_frames_observed", "request_digest":request.request_digest,
            "observation_digest":observation_digest, "frame_count":frame_summaries.len(),
            "truncated":frame_summaries.len()>64,
            "frames":frame_summaries.into_iter().take(64).collect::<Vec<_>>(), "code":frame_evidence})
    );
    eprintln!(
        "{}",
        json!({"event":"native_read_cigl_observed",
        "request_digest":request.request_digest, "context_digest":proof.context.digest()?,
        "observation_digest":observation_digest, "profile_digest":scope.profile_digest,
        "block_hash":rpc_hash(&anchor.anchor().block_hash), "opcode_steps":proof.trace.steps(),
        "root_frames":1, "nested_frames":proof.trace.inspection.frames.len().saturating_sub(1),
        "exchange_count":proof.exchanges.len(), "valid_until_ms":proof.valid_until_ms})
    );
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Structural owner fixture only. It exercises binding checks without
    // pretending that uploaded frames constitute live provider acquisition.
    fn bound_fixture() -> (ObservedReadCiglTrace, RuntimeRequest, VerifiedChainAnchor) {
        use crate::provider_connection::ConnectionStatus;
        use crate::route_witness::ChainAnchorBindings;
        use pc_policy_core::runtime_wire::Signer;
        use pc_runtime_types::{ContractInvocation, RequestClass, Transport};

        let params = json!([{"to":hex(&[0x11;20]),"data":"0x3fa4f245"},"0x10"]);
        let code_digest = Digest::of(b"code");
        let mut request = RuntimeRequest {
            visibility: None,
            deployment: None,
            request_id: "read-unit".into(),
            method: "eth_call".into(),
            params_digest: Digest::of(crate::rfc8785_canonical_bytes(&params).unwrap()),
            transport: Transport::Http,
            batch_index: 0,
            request_digest: Digest::of([]),
            class: RequestClass::Read,
            received_at_ms: 100,
            deadline_at_ms: 1_000,
            response_budget_bytes: 1024,
            invocation: Some(ContractInvocation {
                chain_id: "92870".into(),
                network_id: "watr".into(),
                genesis_digest: Digest::of(b"genesis"),
                contract_address: [0x11; 20],
                proxy_address: None,
                implementation_address: None,
                code_digest: code_digest.clone(),
                implementation_code_digest: None,
                abi_digest: Digest::of(b"abi"),
                calldata: vec![0x3f, 0xa4, 0xf2, 0x45],
                nested_calls: vec![],
            }),
        };
        request.request_digest = request.computed_digest().unwrap();
        let material = ChainAnchor {
            chain_environment_id: "watr".into(),
            chain_id: 92870,
            block_number: 16,
            block_hash: Digest::of(b"block16"),
            state_root: Digest::of(b"state16"),
            canonical_generation: 1,
            observed_at_ns: 100_000_000,
        };
        let signer = Signer::from_secret_bytes([53; 32]).unwrap();
        let anchor = VerifiedChainAnchor::verify(
            &signer.verifier(),
            &material.sign(&signer).unwrap(),
            &ChainAnchorBindings {
                chain_environment_id: "watr",
                chain_id: 92870,
                canonical_generation: 1,
                maximum_age_ns: 900_000_000,
            },
            200_000_000,
        )
        .unwrap();
        let context = UnsignedCallContextV1::capture(
            UnsignedCallIntentV1::capture(&request, &params).unwrap(),
            &request,
            &anchor,
            100_000,
        )
        .unwrap();
        let limits = TraceLimits {
            max_depth: 8,
            max_frames: 32,
            max_response_bytes: 100_000,
            timeout_ms: 5_000,
        };
        let calls = json!({"type":"CALL","from":hex(&[0;20]),"to":hex(&[0x11;20]),
            "input":"0x3fa4f245","value":"0x0","gas":"0x186a0","gasUsed":"0x5208","output":"0x01"});
        let opcodes = json!({"failed":false,"gas":21000,"returnValue":"01",
            "structLogs":[{"pc":0,"op":"STOP","gas":50000,"gasCost":0,"depth":1}]});
        let trace = inspect_geth_trace(
            &serde_json::to_vec(&calls).unwrap(),
            &context.trace_root(),
            limits,
        )
        .unwrap()
        .cross_check(&serde_json::to_vec(&opcodes).unwrap())
        .unwrap();
        let proof = ObservedReadCiglTrace {
            connection: ConnectionRecord {
                provider_id: "provider".into(),
                endpoint_id: "endpoint".into(),
                endpoint_generation: 1,
                resolution_generation: 1,
                endpoint_content_digest: Digest::of(b"endpoint"),
                resolution_content_digest: Digest::of(b"resolution"),
                dispatcher_generation: 1,
                configuration_digest: Digest::of(b"connection"),
                valid_until_ms: 1_000,
                status: ConnectionStatus::Prepared,
            },
            context,
            profile_digest: Digest::of(b"profile"),
            route_witness_set_digest: Digest::of(b"route"),
            completed_at_ms: 200,
            valid_until_ms: 1_000,
            exchanges: vec![(Digest::of(b"request"), Digest::of(b"response")); 9],
            trace,
            code_observations: BTreeMap::from([([0x11; 20], code_digest)]),
            deadline: Instant::now() + Duration::from_secs(5),
            remaining_response_bytes: 1024,
            response_check_started: AtomicBool::new(false),
        };
        (proof, request, anchor)
    }

    #[test]
    fn read_observation_and_response_proof_reject_rebinding_expiry_and_incomplete_evidence() {
        let (mut proof, request, anchor) = bound_fixture();
        let connection = proof.connection.clone();
        let profile = proof.profile_digest.clone();
        let route = proof.route_witness_set_digest.clone();
        let scope = ObservationScope {
            profile_digest: &profile,
            route_witness_set_digest: &route,
        };
        for now in [200, 999] {
            proof
                .validate(&connection, &request, &anchor, &scope, now)
                .unwrap();
        }
        for now in [199, 1_000] {
            assert!(
                proof
                    .validate(&connection, &request, &anchor, &scope, now)
                    .is_err()
            );
        }
        let mut foreign = connection.clone();
        foreign.dispatcher_generation += 1;
        assert!(
            proof
                .validate(&foreign, &request, &anchor, &scope, 200)
                .is_err()
        );
        let mut changed_request = request.clone();
        changed_request.request_id = "another-read".into();
        changed_request.request_digest = changed_request.computed_digest().unwrap();
        assert!(
            proof
                .validate(&connection, &changed_request, &anchor, &scope, 200)
                .is_err()
        );
        let response_anchor = ObservedReadResponseAnchor {
            observation_digest: proof.digest().unwrap(),
            context_digest: proof.context.digest().unwrap(),
            exchange: (
                Digest::of(b"header request"),
                Digest::of(b"header response"),
            ),
            checked_at_ms: 210,
            valid_until_ms: 1_000,
        };
        response_anchor.validate(&proof, 210).unwrap();
        assert!(response_anchor.validate(&proof, 209).is_err());
        assert!(response_anchor.validate(&proof, 1_000).is_err());
        proof.profile_digest = Digest::of(b"replacement profile");
        assert!(
            proof
                .validate(&connection, &request, &anchor, &scope, 210)
                .is_err()
        );
        assert!(response_anchor.validate(&proof, 210).is_err());
        proof.profile_digest = profile.clone();
        proof.exchanges.pop();
        assert!(
            proof
                .validate(&connection, &request, &anchor, &scope, 210)
                .is_err()
        );
        proof
            .exchanges
            .push((Digest::of(b"request"), Digest::of(b"response")));
        proof.trace.steps = 0;
        assert!(
            proof
                .validate(&connection, &request, &anchor, &scope, 210)
                .is_err()
        );
    }

    #[test]
    fn read_response_budget_accounts_for_both_traces_every_code_read_and_all_headers() {
        let limits = TraceLimits {
            max_depth: 8,
            max_frames: 64,
            max_response_bytes: 2_000_000,
            timeout_ms: 15_000,
        };
        assert_eq!(
            response_budget(limits).unwrap(),
            4_000_000
                + 128 * CODE_RESPONSE_BYTES
                + 6 * HEADER_RESPONSE_BYTES
                + QUANTITY_RESPONSE_BYTES
        );
        let smaller = TraceLimits {
            max_response_bytes: 1_000,
            ..limits
        };
        assert_eq!(
            response_budget(smaller).unwrap(),
            2_000 + 128_000 + 6 * HEADER_RESPONSE_BYTES + QUANTITY_RESPONSE_BYTES
        );
    }

    #[test]
    fn selected_read_header_rejects_reorg_number_root_and_zero_gas() {
        let anchor = ChainAnchor {
            chain_environment_id: "watr".into(),
            chain_id: 92870,
            block_number: 16,
            block_hash: Digest::of(b"block16"),
            state_root: Digest::of(b"root16"),
            canonical_generation: 1,
            observed_at_ns: 1,
        };
        let good = json!({"hash":rpc_hash(&anchor.block_hash),"number":"0x10",
            "stateRoot":rpc_hash(&anchor.state_root),"gasLimit":"0x1000000"});
        assert_eq!(selected_header(&good, &anchor).unwrap(), 16_777_216);
        for (key, value) in [
            ("hash", json!(rpc_hash(&Digest::of(b"reorg")))),
            ("number", json!("0x11")),
            ("stateRoot", json!(rpc_hash(&Digest::of(b"wrong")))),
            ("gasLimit", json!("0x0")),
        ] {
            let mut wrong = good.clone();
            wrong[key] = value;
            assert!(selected_header(&wrong, &anchor).is_err());
        }
    }
    #[test]
    fn protected_result_uses_the_parsers_unprefixed_hex_digest() {
        let expected =
            Digest::of("0000000000000000000000000000000000000000000000000000000000000001");
        assert!(
            require_output_digest(
                &json!("0x0000000000000000000000000000000000000000000000000000000000000001"),
                &expected
            )
            .is_ok()
        );
        for result in [
            json!("0x01"),
            json!("0x02"),
            json!(1),
            json!({"result":"0x01"}),
        ] {
            assert!(require_output_digest(&result, &expected).is_err());
        }
        assert!(require_output_digest(&json!("0x"), &Digest::of("")).is_ok());
        assert!(require_output_digest(&json!("0x01"), &Digest::of("0x01")).is_err());
        assert!(require_output_digest(&json!("0x01"), &Digest::of([1])).is_err());
    }
}
