//! Source-owned finite log-query resolution. Tags and hashes are resolved on
//! the pinned route; callers never supply authoritative block headers.
use crate::{
    provider_connection::{ConnectionRecord, HttpConnectionSnapshot},
    source_header::SourceBlockHeader,
};
use pc_policy_core::event_stream::{
    query::{
        BlockQuery, BlockSelector, EventLogQuery, MAX_EVENT_READ_BLOCKS, MAX_EVENT_READ_PARTITIONS,
        require_finite_range,
    },
    record::quantity,
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin};
use tokio::time::Instant;

mod exchange;
pub use exchange::{EventQueryExchange, MAX_EVENT_OBSERVATION_BYTES};

/// The protected query source cannot perform egress on its own. Its installed
/// transport must admit each exact exchange through PDS and durable Broker
/// custody under the already-authenticated original event intent.
pub trait EventQueryTransport: Send + Sync {
    fn exchange<'a>(
        &'a self,
        body: Vec<u8>,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = RuntimeResult<Vec<u8>>> + Send + 'a>>;
}

pub struct ResolvedEventQuery {
    query: EventLogQuery,
    connection: ConnectionRecord,
    request_digest: Digest,
    blocks: Vec<SourceBlockHeader>,
    evidence_digest: Digest,
    chain_id: u64,
    observed_at_ms: u64,
    valid_until_ms: u64,
}
impl ResolvedEventQuery {
    pub fn blocks(&self) -> &[SourceBlockHeader] {
        &self.blocks
    }
    pub fn evidence_digest(&self) -> &Digest {
        &self.evidence_digest
    }
    pub fn read_anchor(
        &self,
        request: &pc_runtime_types::RuntimeRequest,
    ) -> RuntimeResult<crate::event_anchor::ObservedEventAnchor> {
        let read = request
            .visibility
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let header = self
            .blocks
            .iter()
            .find(|block| block.number == read.block_number)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        crate::event_anchor::ObservedEventAnchor::resolved_read(
            &self.connection,
            request,
            self.chain_id,
            header.clone(),
            self.observed_at_ms,
            self.valid_until_ms,
            &self.evidence_digest,
        )
    }
    pub fn require_binding(
        &self,
        query: &EventLogQuery,
        request_digest: &Digest,
        connection: &ConnectionRecord,
    ) -> RuntimeResult<()> {
        if query != &self.query
            || request_digest != &self.request_digest
            || connection != &self.connection
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }
    /// Consuming revalidation is the last source observation before aggregate
    /// release. Its opaque product cannot be fabricated by a response collector.
    pub async fn revalidate(
        self,
        connection: &HttpConnectionSnapshot,
        transport: &dyn EventQueryTransport,
        deadline: Instant,
        current: &(dyn Fn() -> RuntimeResult<()> + Sync),
    ) -> RuntimeResult<ConfirmedEventQuery> {
        if connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?
            != &self.connection
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let mut exchanges = Vec::new();
        for expected in &self.blocks {
            let value = rpc(
                connection,
                transport,
                &self.request_digest,
                MAX_EVENT_READ_BLOCKS as usize,
                "eth_getBlockByNumber",
                json!([format!("0x{:x}", expected.number), false]),
                deadline,
                current,
                &mut exchanges,
            )
            .await?;
            let actual = header(&value)?;
            if actual.number != expected.number
                || actual.hash != expected.hash
                || actual.parent_hash != expected.parent_hash
                || actual.state_root != expected.state_root
            {
                return Err(RuntimeError::ResponseWithheld);
            }
        }
        current()?;
        connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        Ok(ConfirmedEventQuery {
            resolution: self,
            deadline,
        })
    }
}

/// Non-authorizing evidence of final canonical observation, tied to the original
/// resolution and deadline. Construction stays with the pinned source owner.
pub struct ConfirmedEventQuery {
    resolution: ResolvedEventQuery,
    deadline: Instant,
}
impl ConfirmedEventQuery {
    pub fn require_resolution(
        &self,
        query: &EventLogQuery,
        request_digest: &Digest,
        evidence_digest: &Digest,
    ) -> RuntimeResult<()> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .as_millis();
        if now_ms < u128::from(self.resolution.observed_at_ms)
            || now_ms >= u128::from(self.resolution.valid_until_ms)
        {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        if Instant::now() >= self.deadline {
            return Err(RuntimeError::BudgetExhausted);
        }
        if query != &self.resolution.query
            || request_digest != &self.resolution.request_digest
            || evidence_digest != &self.resolution.evidence_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }
}

fn header(value: &Value) -> RuntimeResult<SourceBlockHeader> {
    let number = quantity(
        value["number"]
            .as_str()
            .ok_or(RuntimeError::ResponseWithheld)?,
    )?;
    SourceBlockHeader::decode(value, number).map_err(|_| RuntimeError::ResponseWithheld)
}

pub async fn resolve(
    connection: &HttpConnectionSnapshot,
    query: &EventLogQuery,
    request_digest: &Digest,
    chain_id: u64,
    genesis: &Digest,
    authority: &crate::read_block_authority::ReadBlockAuthority,
    binding_count: usize,
    maximum_blocks: u64,
    transport: &dyn EventQueryTransport,
    deadline: Instant,
    current: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<ResolvedEventQuery> {
    if chain_id == 0 || binding_count == 0 || maximum_blocks == 0 {
        return Err(RuntimeError::InvalidInput);
    }
    let started_at_ms =
        crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let remaining = u64::try_from(
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis(),
    )
    .map_err(|_| RuntimeError::InvalidInput)?;
    // This finite HTTP resolution belongs to the signed request budget. The
    // independent stream-record anchor age must not truncate that operation;
    // canonical blocks and all current authority are rechecked before release.
    let valid_until_ms = started_at_ms
        .checked_add(remaining)
        .ok_or(RuntimeError::InvalidInput)?;
    authority.validate()?;
    if binding_count > MAX_EVENT_READ_PARTITIONS {
        return Err(RuntimeError::BudgetExhausted);
    }
    if let BlockQuery::Range { from, to } = &query.blocks {
        for selector in [from, to] {
            if let BlockSelector::Number(number) = selector {
                authority.require_number(*number)?;
            }
        }
    }
    // Reject numeric work outside authority/budget before even metadata dispatch.
    if let BlockQuery::Range {
        from: BlockSelector::Number(from),
        to: BlockSelector::Number(to),
    } = &query.blocks
    {
        require_work(*from, *to, binding_count, maximum_blocks, authority)?;
    }
    let mut exchanges = Vec::new();
    let maximum = MAX_EVENT_READ_BLOCKS as usize + 5;
    let chain = rpc(
        connection,
        transport,
        request_digest,
        maximum,
        "eth_chainId",
        json!([]),
        deadline,
        current,
        &mut exchanges,
    )
    .await?;
    if chain != format!("0x{chain_id:x}") {
        return Err(RuntimeError::ResponseWithheld);
    }
    // The first exchange establishes chain and caller admission. For an
    // already authorized numeric range, the two headers are independent.
    // Reserve distinct exchange IDs and record them in deterministic order.
    let genesis_rpc = rpc_at(
        connection,
        transport,
        request_digest,
        maximum,
        "eth_getBlockByNumber",
        json!(["0x0", false]),
        deadline,
        current,
        exchanges.len(),
    );
    let (origin, mut first) = match &query.blocks {
        BlockQuery::Range {
            from: BlockSelector::Number(from),
            to: BlockSelector::Number(_),
        } if *from != 0 => {
            let first_rpc = rpc_at(
                connection,
                transport,
                request_digest,
                maximum,
                "eth_getBlockByNumber",
                json!([format!("0x{from:x}"), false]),
                deadline,
                current,
                exchanges.len() + 1,
            );
            let (origin, first) = tokio::join!(genesis_rpc, first_rpc);
            (origin?, Some(first?))
        }
        _ => (genesis_rpc.await?, None),
    };
    exchanges.push(origin.1);
    let origin = header(&origin.0)?;
    if origin.number != 0 || origin.hash != genesis.as_str() {
        return Err(RuntimeError::ResponseWithheld);
    }
    let mut selected_hash = None;
    let mut tag_pins = std::collections::BTreeMap::new();
    let (from, to) = match &query.blocks {
        BlockQuery::Hash(hash) => {
            let value = rpc(
                connection,
                transport,
                request_digest,
                maximum,
                "eth_getBlockByHash",
                json!([hash, false]),
                deadline,
                current,
                &mut exchanges,
            )
            .await?;
            let selected = header(&value)?;
            if format!("0x{}", selected.hash) != *hash {
                return Err(RuntimeError::ResponseWithheld);
            }
            selected_hash = Some(selected.hash);
            (selected.number, selected.number)
        }
        BlockQuery::Range { from, to } => {
            let mut resolved = std::collections::BTreeMap::new();
            let mut bounds = Vec::new();
            for selector in [from, to] {
                if let BlockSelector::Number(number) = selector {
                    bounds.push(*number);
                    continue;
                }
                let tag = selector.rpc_value();
                let number = if let Some(number) = resolved.get(&tag) {
                    *number
                } else {
                    let value = rpc(
                        connection,
                        transport,
                        request_digest,
                        maximum,
                        "eth_getBlockByNumber",
                        json!([tag, false]),
                        deadline,
                        current,
                        &mut exchanges,
                    )
                    .await?;
                    let selected = header(&value)?;
                    if tag_pins
                        .insert(
                            selected.number,
                            (
                                selected.hash.clone(),
                                selected.parent_hash.clone(),
                                selected.state_root.clone(),
                            ),
                        )
                        .is_some_and(|previous| {
                            previous
                                != (
                                    selected.hash.clone(),
                                    selected.parent_hash.clone(),
                                    selected.state_root.clone(),
                                )
                        })
                    {
                        return Err(RuntimeError::ResponseWithheld);
                    }
                    resolved.insert(tag, selected.number);
                    selected.number
                };
                bounds.push(number);
            }
            (bounds[0], bounds[1])
        }
    };
    require_work(from, to, binding_count, maximum_blocks, authority)?;
    let mut blocks: Vec<SourceBlockHeader> = Vec::new();
    for number in from..=to {
        let selected = if number == 0 {
            origin.clone()
        } else if let Some((value, proof)) = first.take() {
            exchanges.push(proof);
            header(&value)?
        } else {
            let value = rpc(
                connection,
                transport,
                request_digest,
                maximum,
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), false]),
                deadline,
                current,
                &mut exchanges,
            )
            .await?;
            header(&value)?
        };
        if selected.number != number
            || selected_hash
                .as_ref()
                .is_some_and(|hash| hash != &selected.hash)
            || tag_pins.get(&number).is_some_and(|pin| {
                pin.0 != selected.hash
                    || pin.1 != selected.parent_hash
                    || pin.2 != selected.state_root
            })
            || blocks
                .last()
                .is_some_and(|previous| previous.hash != selected.parent_hash)
        {
            return Err(RuntimeError::ResponseWithheld);
        }
        blocks.push(selected);
    }
    current()?;
    let record = connection
        .record()
        .map_err(|_| RuntimeError::GenerationMismatch)?
        .clone();
    let observed_at_ms =
        crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let valid_until_ms = valid_until_ms.min(record.valid_until_ms);
    if observed_at_ms >= valid_until_ms {
        return Err(RuntimeError::ExpiredAuthorization);
    }
    let evidence_digest = Digest::of(pc_runtime_types::canonical_bytes(&(
        "openpc:event-query-resolution:v1",
        request_digest,
        query,
        &record,
        exchanges,
    ))?);
    Ok(ResolvedEventQuery {
        query: query.clone(),
        connection: record,
        request_digest: request_digest.clone(),
        blocks,
        evidence_digest,
        chain_id,
        observed_at_ms,
        valid_until_ms,
    })
}

fn require_work(
    from: u64,
    to: u64,
    bindings: usize,
    maximum_blocks: u64,
    authority: &crate::read_block_authority::ReadBlockAuthority,
) -> RuntimeResult<()> {
    let blocks = require_finite_range(from, to)?;
    if blocks > maximum_blocks.min(MAX_EVENT_READ_BLOCKS) {
        return Err(RuntimeError::BudgetExhausted);
    }
    authority.require_number(from)?;
    authority.require_number(to)?;
    if blocks
        .checked_mul(bindings as u64)
        .is_none_or(|work| work > MAX_EVENT_READ_PARTITIONS as u64)
    {
        return Err(RuntimeError::BudgetExhausted);
    }
    Ok(())
}

async fn rpc(
    connection: &HttpConnectionSnapshot,
    transport: &dyn EventQueryTransport,
    request_digest: &Digest,
    maximum_exchanges: usize,
    method: &str,
    params: Value,
    deadline: Instant,
    current: &(dyn Fn() -> RuntimeResult<()> + Sync),
    exchanges: &mut Vec<(Digest, Digest)>,
) -> RuntimeResult<Value> {
    let (value, proof) = rpc_at(
        connection,
        transport,
        request_digest,
        maximum_exchanges,
        method,
        params,
        deadline,
        current,
        exchanges.len(),
    )
    .await?;
    exchanges.push(proof);
    Ok(value)
}

async fn rpc_at(
    connection: &HttpConnectionSnapshot,
    transport: &dyn EventQueryTransport,
    request_digest: &Digest,
    maximum_exchanges: usize,
    method: &str,
    params: Value,
    deadline: Instant,
    current: &(dyn Fn() -> RuntimeResult<()> + Sync),
    index: usize,
) -> RuntimeResult<(Value, (Digest, Digest))> {
    if index >= maximum_exchanges || Instant::now() >= deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    current()?;
    connection
        .require_current()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let id = format!("event-query:{}:{}", request_digest.as_str(), index);
    let outbound = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    let body = crate::rfc8785_canonical_bytes(&outbound).map_err(|_| RuntimeError::InvalidInput)?;
    let request = Digest::of(&body);
    let bytes = transport.exchange(body, deadline).await?;
    if bytes.len() > MAX_EVENT_OBSERVATION_BYTES {
        return Err(RuntimeError::ResponseWithheld);
    }
    let response =
        crate::parse_strict_json(&bytes, 16).map_err(|_| RuntimeError::ResponseWithheld)?;
    if response
        .as_object()
        .is_none_or(|object| object.len() != 3 || !object.contains_key("result"))
        || response["jsonrpc"] != "2.0"
        || response["id"] != id
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    current()?;
    connection
        .require_current()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    if Instant::now() >= deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    let proof = (
        request,
        Digest::of(
            crate::rfc8785_canonical_bytes(&response)
                .map_err(|_| RuntimeError::ResponseWithheld)?,
        ),
    );
    Ok((response["result"].clone(), proof))
}
