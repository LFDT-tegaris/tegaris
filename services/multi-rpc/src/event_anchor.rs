//! Real canonical-block observation for an event over the exact prepared HTTP
//! source. This sealed result is source evidence, never caller authorization.
use crate::{
    provider_connection::{ConnectionRecord, HttpConnectionSnapshot},
    route_witness::ChainAnchor,
    source_header::SourceBlockHeader,
};
use pc_policy_core::event_stream::record::{EventLog, quantity};
use pc_runtime_types::{
    Digest, RuntimeError, RuntimeRequest, RuntimeResult, event::EventRecordReference,
};
use serde_json::{Value, json};
use tokio::time::Instant;

pub const MAX_EVENT_ANCHOR_AGE_MS: u64 = 30_000;

pub struct ObservedEventAnchor {
    connection: ConnectionRecord,
    request_digest: Digest,
    record: Option<EventRecordReference>,
    chain_id: u64,
    header: SourceBlockHeader,
    observed_at_ms: u64,
    valid_until_ms: u64,
    evidence_digest: Digest,
}
impl ObservedEventAnchor {
    pub(crate) fn resolved_read(
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
        chain_id: u64,
        header: SourceBlockHeader,
        observed_at_ms: u64,
        valid_until_ms: u64,
        resolution_digest: &Digest,
    ) -> RuntimeResult<Self> {
        request.validate_digest()?;
        let read = request
            .visibility
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if request.class != pc_runtime_types::RequestClass::Read
            || request.method != pc_runtime_types::event::LOGS_METHOD
            || read.block_number != header.number
            || !matches!(read.query, pc_runtime_types::VisibilityReadQuery::Events {
                operation: pc_runtime_types::event::EventOperation::Read, record: None, to_block_number, ..
            } if to_block_number == header.number)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(Self {
            connection: connection.clone(),
            request_digest: request.request_digest.clone(),
            record: None,
            chain_id,
            observed_at_ms,
            valid_until_ms: valid_until_ms.min(request.deadline_at_ms),
            evidence_digest: Digest::of(pc_runtime_types::canonical_bytes(&(
                "openpc:event-query-block-anchor:v1",
                resolution_digest,
                &request.request_digest,
                connection,
                chain_id,
                header.number,
                &header.hash,
                &header.state_root,
                observed_at_ms,
                valid_until_ms,
            ))?),
            header,
        })
    }
    pub fn validate(
        &self,
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
        log: &EventLog,
        now_ms: u64,
    ) -> RuntimeResult<()> {
        if connection != &self.connection
            || request.request_digest != self.request_digest
            || self.record.as_ref() != Some(&log.reference()?)
            || now_ms < self.observed_at_ms
            || now_ms >= self.valid_until_ms
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
    pub fn validate_read(
        &self,
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
        now_ms: u64,
    ) -> RuntimeResult<()> {
        if self.record.is_some()
            || connection != &self.connection
            || request.request_digest != self.request_digest
            || now_ms < self.observed_at_ms
            || now_ms >= self.valid_until_ms
            || !matches!(
                &request
                    .visibility
                    .as_ref()
                    .ok_or(RuntimeError::InvalidAuthorization)?
                    .query,
                pc_runtime_types::VisibilityReadQuery::Events {
                    operation: pc_runtime_types::event::EventOperation::Read,
                    record: None,
                    ..
                }
            )
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
    pub fn digest(&self) -> &Digest {
        &self.evidence_digest
    }
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
    pub fn chain_anchor(&self, environment: &str, generation: u64) -> RuntimeResult<ChainAnchor> {
        if environment.is_empty() || generation == 0 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(ChainAnchor {
            chain_environment_id: environment.into(),
            chain_id: self.chain_id,
            block_number: self.header.number,
            block_hash: Digest::parse(&self.header.hash)?,
            state_root: Digest::parse(&self.header.state_root)?,
            canonical_generation: generation,
            observed_at_ns: self
                .observed_at_ms
                .checked_mul(1_000_000)
                .ok_or(RuntimeError::InvalidInput)?,
        })
    }
}

pub async fn observe_event_anchor(
    connection: &HttpConnectionSnapshot,
    request: &RuntimeRequest,
    log: &EventLog,
    chain_id: u64,
    genesis_hash: &Digest,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<ObservedEventAnchor> {
    request.validate_digest()?;
    log.validate()?;
    let read = request
        .visibility
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    if !matches!(&read.query, pc_runtime_types::VisibilityReadQuery::Events { record: Some(reference), .. } if reference == &log.reference()?)
        || read.block_number != quantity(&log.block_number)?
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    if chain_id == 0 || log.removed {
        return Err(RuntimeError::ResponseWithheld);
    }
    let observed = observe_block(
        connection,
        request,
        quantity(&log.block_number)?,
        Some(log.reference()?),
        chain_id,
        genesis_hash,
        deadline,
        revalidate,
    )
    .await?;
    if format!("0x{}", observed.header.hash) != log.block_hash {
        return Err(RuntimeError::ResponseWithheld);
    }
    Ok(observed)
}

async fn observe_block(
    connection: &HttpConnectionSnapshot,
    request: &RuntimeRequest,
    number: u64,
    record: Option<EventRecordReference>,
    chain_id: u64,
    genesis_hash: &Digest,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<ObservedEventAnchor> {
    if chain_id == 0 {
        return Err(RuntimeError::InvalidInput);
    }
    revalidate()?;
    connection
        .require_current()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let now = crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let valid_until_ms = request.deadline_at_ms.min(
        connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?
            .valid_until_ms,
    );
    if now >= valid_until_ms {
        return Err(RuntimeError::ExpiredAuthorization);
    }
    let mut exchanges = Vec::new();
    let result = async {
        let chain = timed_anchor_rpc(
            connection,
            &request.request_digest,
            3,
            "eth_chainId",
            json!([]),
            deadline,
            revalidate,
            &mut exchanges,
        )
        .await?;
        if chain != format!("0x{chain_id:x}") {
            return Err(RuntimeError::ResponseWithheld);
        }
        let genesis = timed_anchor_rpc(
            connection,
            &request.request_digest,
            3,
            "eth_getBlockByNumber",
            json!(["0x0", false]),
            deadline,
            revalidate,
            &mut exchanges,
        )
        .await?;
        let genesis =
            SourceBlockHeader::decode(&genesis, 0).map_err(|_| RuntimeError::ResponseWithheld)?;
        if genesis.hash != genesis_hash.as_str() {
            return Err(RuntimeError::ResponseWithheld);
        }
        let header = timed_anchor_rpc(
            connection,
            &request.request_digest,
            3,
            "eth_getBlockByNumber",
            json!([format!("0x{number:x}"), false]),
            deadline,
            revalidate,
            &mut exchanges,
        )
        .await?;
        let header = SourceBlockHeader::decode(&header, number)
            .map_err(|_| RuntimeError::ResponseWithheld)?;
        Ok(header)
    }
    .await;
    let header = result?;
    revalidate()?;
    connection
        .require_current()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let completed_at_ms =
        crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if completed_at_ms >= valid_until_ms {
        return Err(RuntimeError::ExpiredAuthorization);
    }
    let evidence_digest = Digest::of(pc_runtime_types::canonical_bytes(&(
        "openpc:event-anchor:v1",
        connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?,
        &request.request_digest,
        &record,
        chain_id,
        genesis_hash,
        &header.hash,
        &header.state_root,
        completed_at_ms,
        valid_until_ms,
        exchanges,
    ))?);
    Ok(ObservedEventAnchor {
        connection: connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?
            .clone(),
        request_digest: request.request_digest.clone(),
        record,
        chain_id,
        header,
        observed_at_ms: completed_at_ms,
        valid_until_ms,
        evidence_digest,
    })
}

pub(crate) async fn rpc(
    connection: &HttpConnectionSnapshot,
    request_digest: &Digest,
    maximum_exchanges: usize,
    method: &str,
    params: Value,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
    exchanges: &mut Vec<(Digest, Digest)>,
) -> RuntimeResult<Value> {
    if exchanges.len() >= maximum_exchanges {
        return Err(RuntimeError::BudgetExhausted);
    }
    revalidate()?;
    let id = format!(
        "event-anchor:{}:{}",
        request_digest.as_str(),
        exchanges.len()
    );
    let outbound = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    connection
        .require_current()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let bytes =
        crate::rfc8785_canonical_bytes(&outbound).map_err(|_| RuntimeError::InvalidInput)?;
    let mut transport_timing =
        crate::event_timing::Step::start("ANCHOR_PROVIDER_IO", request_digest.as_str());
    let response_bytes = connection
        .connection()
        .map_err(|_| RuntimeError::GenerationMismatch)?
        .post_json_with_response_limit(bytes, deadline, 1024 * 1024)
        .await
        .map_err(|error| match error {
            crate::provider_connection::ConnectionError::DeadlineExceeded => {
                RuntimeError::BudgetExhausted
            }
            _ => RuntimeError::RuntimeUnavailable,
        });
    transport_timing.finish(&response_bytes);
    let bytes = response_bytes?;
    connection
        .require_current()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let response =
        crate::parse_strict_json(&bytes, 16).map_err(|_| RuntimeError::ResponseWithheld)?;
    revalidate()?;
    if response
        .as_object()
        .is_none_or(|object| object.len() != 3 || !object.contains_key("result"))
        || response["jsonrpc"] != "2.0"
        || response["id"] != id
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    exchanges.push((
        Digest::of(
            crate::rfc8785_canonical_bytes(&outbound).map_err(|_| RuntimeError::InvalidInput)?,
        ),
        Digest::of(
            crate::rfc8785_canonical_bytes(&response)
                .map_err(|_| RuntimeError::ResponseWithheld)?,
        ),
    ));
    Ok(response["result"].clone())
}

async fn timed_anchor_rpc(
    connection: &HttpConnectionSnapshot,
    request_digest: &Digest,
    maximum_exchanges: usize,
    method: &'static str,
    params: Value,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
    exchanges: &mut Vec<(Digest, Digest)>,
) -> RuntimeResult<Value> {
    let mut timing = crate::event_timing::Step::start(method, request_digest.as_str());
    let result = rpc(
        connection,
        request_digest,
        maximum_exchanges,
        method,
        params,
        deadline,
        revalidate,
        exchanges,
    )
    .await;
    timing.finish(&result);
    result
}
