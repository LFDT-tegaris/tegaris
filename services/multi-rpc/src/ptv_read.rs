//! Observe the actual block pinned by admitted PTV, never the qualification
//! sample. This sealed result grants no read, retry or response release.
use crate::{
    observation_rpc::ObservationRpc,
    provider_connection::{ConnectionLease, ConnectionRecord},
    route_witness::ChainAnchor,
    source_header::SourceBlockHeader,
    write_preflight::quantity_u64,
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeRequest, RuntimeResult, canonical_bytes};
use serde_json::json;
use tokio::time::Instant;

pub struct ObservedPtvReadAnchor {
    connection: ConnectionRecord,
    request_digest: Digest,
    chain_id: u64,
    header: SourceBlockHeader,
    observed_at_ms: u64,
    valid_until_ms: u64,
    evidence_digest: Digest,
}
impl ObservedPtvReadAnchor {
    pub fn validate(
        &self,
        connection: &ConnectionRecord,
        request: &RuntimeRequest,
        now_ms: u64,
    ) -> RuntimeResult<()> {
        if &self.connection != connection
            || self.request_digest != request.request_digest
            || request
                .visibility
                .as_ref()
                .is_none_or(|r| r.block_number != self.header.number)
            || now_ms < self.observed_at_ms
            || now_ms >= self.valid_until_ms
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
    pub fn digest(&self) -> &Digest {
        &self.evidence_digest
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
pub async fn observe_ptv_read_anchor(
    connection: &ConnectionLease,
    request: &RuntimeRequest,
    chain_id: u64,
    expected_hash: &Digest,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<ObservedPtvReadAnchor> {
    let read = request
        .visibility
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    if !matches!(
        read.query,
        pc_runtime_types::VisibilityReadQuery::Transaction { .. }
            | pc_runtime_types::VisibilityReadQuery::Receipt { .. }
    ) || chain_id == 0
    {
        return Err(RuntimeError::InvalidInput);
    }
    revalidate()?;
    let record = connection
        .record()
        .map_err(|_| RuntimeError::GenerationMismatch)?
        .clone();
    let mut rpc = ObservationRpc {
        connection,
        request_digest: &request.request_digest,
        deadline,
        revalidate,
        exchanges: Vec::new(),
        maximum_calls: 2,
        maximum_depth: 12,
        purpose: "ptv-read-anchor",
    };
    if quantity_u64(
        &rpc.rpc_with_response_limit("eth_chainId", json!([]), 1024)
            .await?,
    )? != chain_id
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let header = rpc
        .rpc_with_response_limit(
            "eth_getBlockByNumber",
            json!([format!("0x{:x}", read.block_number), false]),
            524288,
        )
        .await?;
    let header = SourceBlockHeader::decode(&header, read.block_number)
        .map_err(|_| RuntimeError::ResponseWithheld)?;
    if header.hash != expected_hash.as_str() {
        return Err(RuntimeError::GenerationMismatch);
    }
    revalidate()?;
    if &record
        != connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let now = crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let expiry = record.valid_until_ms.min(request.deadline_at_ms);
    if now >= expiry {
        return Err(RuntimeError::ExpiredAuthorization);
    }
    let evidence_digest = Digest::of(canonical_bytes(&(
        "openpc:ptv-read-anchor:v1",
        &record,
        &request.request_digest,
        chain_id,
        expected_hash,
        read.block_number,
        &header.state_root,
        now,
        expiry,
        &rpc.exchanges,
    ))?);
    Ok(ObservedPtvReadAnchor {
        connection: record,
        request_digest: request.request_digest.clone(),
        chain_id,
        header,
        observed_at_ms: now,
        valid_until_ms: expiry,
        evidence_digest,
    })
}
