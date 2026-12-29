//! Bounded historical reads from an admitted, pinned provider transport.
//! Returned chain data still needs transaction, PTV and Event authorization.
use crate::{
    observation_rpc::ObservationRpc,
    provider_connection::{ConnectionLease, ConnectionRecord, now_ms},
    source_header::SourceBlockHeader,
    write_preflight::quantity_u64,
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde_json::{Value, json};
use tokio::time::Instant;
use uuid::Uuid;

const HEADER_BYTES: usize = 512 * 1024;
const QUANTITY_BYTES: usize = 1024;
const TRANSACTION_BYTES: usize = 128 * 1024;
const RECEIPT_BYTES: usize = 512 * 1024;
const RESPONSE_DEPTH: u32 = 16;
const PURPOSE: &str = "privacy-explorer-provider-read";
const BLOCK_BY_NUMBER: &str = "eth_getBlockByNumber";
const TRANSACTION_BY_HASH: &str = "eth_getTransactionByHash";
const RECEIPT_BY_HASH: &str = "eth_getTransactionReceipt";

#[derive(Clone, Copy)]
pub struct ExplorerProviderCapabilities {
    pub block_headers: bool,
    pub transaction: bool,
    pub receipt: bool,
}

impl ExplorerProviderCapabilities {
    pub fn from_qualified(
        profile: &pc_provider_api::ProviderProfileV1,
        plan: &crate::provider_probe::HashPinnedCallProbePlan,
    ) -> Self {
        let allows = |method: &str, class: &str| {
            profile
                .method_data_classes
                .iter()
                .any(|pair| pair.method == method && pair.data_class == class)
        };
        Self {
            block_headers: plan.block_header.is_some(),
            transaction: allows(TRANSACTION_BY_HASH, "TRANSACTION"),
            receipt: allows(RECEIPT_BY_HASH, "RECEIPT"),
        }
    }
}

fn observation_id() -> Digest {
    // The common transport logs digests. A fresh correlation ID prevents
    // those digests from being used to test guesses for private read targets.
    Digest::of(Uuid::now_v7().as_bytes())
}

pub struct ExplorerProviderScope<'a> {
    pub chain_id: u64,
    pub genesis: &'a Digest,
    pub anchor_number: u64,
    pub anchor_hash: &'a Digest,
}

pub struct VerifiedExplorerAnchor {
    pub block_number: u64,
    pub block_hash: Digest,
    pub chain_id: u64,
    pub genesis: Digest,
    source: ConnectionRecord,
}

fn provider_source(connection: &ConnectionLease) -> RuntimeResult<&ConnectionRecord> {
    connection
        .record()
        .map_err(|_| RuntimeError::RuntimeUnavailable)
}

fn header(value: &Value, number: u64) -> RuntimeResult<SourceBlockHeader> {
    SourceBlockHeader::decode(value, number).map_err(|_| RuntimeError::ResponseWithheld)
}

pub async fn verify_explorer_anchor(
    connection: &ConnectionLease,
    scope: ExplorerProviderScope<'_>,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<VerifiedExplorerAnchor> {
    let original = provider_source(connection)?.clone();
    let request_digest = observation_id();
    let mut rpc = ObservationRpc {
        connection,
        request_digest: &request_digest,
        deadline,
        revalidate,
        exchanges: Vec::new(),
        maximum_calls: 4,
        maximum_depth: RESPONSE_DEPTH,
        purpose: PURPOSE,
    };
    let values = rpc
        .exchange_group(vec![
            ("eth_chainId", json!([]), QUANTITY_BYTES, RESPONSE_DEPTH),
            (
                BLOCK_BY_NUMBER,
                json!(["0x0", false]),
                HEADER_BYTES,
                RESPONSE_DEPTH,
            ),
            (
                BLOCK_BY_NUMBER,
                json!(["finalized", false]),
                HEADER_BYTES,
                RESPONSE_DEPTH,
            ),
            (
                BLOCK_BY_NUMBER,
                json!([format!("0x{:x}", scope.anchor_number), false]),
                HEADER_BYTES,
                RESPONSE_DEPTH,
            ),
        ])
        .await?;
    let [(chain, _), (genesis, _), (finalized, _), (anchor, _)] =
        <[_; 4]>::try_from(values).map_err(|_| RuntimeError::ResponseWithheld)?;
    let finalized_height = quantity_u64(&finalized["number"])?;
    let finalized = header(&finalized, finalized_height)?;
    let anchor = header(&anchor, scope.anchor_number)?;
    if scope.chain_id == 0
        || quantity_u64(&chain)? != scope.chain_id
        || header(&genesis, 0)?.hash != scope.genesis.as_str()
        || anchor.hash != scope.anchor_hash.as_str()
        || anchor.number > finalized.number
        || (anchor.number == finalized.number && anchor.hash != finalized.hash)
        || now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)? >= original.valid_until_ms
        || provider_source(connection)? != &original
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    revalidate()?;
    Ok(VerifiedExplorerAnchor {
        block_number: anchor.number,
        block_hash: scope.anchor_hash.clone(),
        chain_id: scope.chain_id,
        genesis: scope.genesis.clone(),
        source: original,
    })
}

pub struct ExplorerOccurrence<'a> {
    pub block_number: u64,
    pub block_hash: &'a Digest,
    pub transaction_hash: &'a Digest,
    pub transaction_index: u64,
}

pub struct ExplorerCandidatePosition<'a> {
    pub transaction_hash: &'a Digest,
    pub transaction_index: u64,
}

fn check_canonical_positions(
    block: &Value,
    block_number: u64,
    block_hash: &Digest,
    candidates: &[ExplorerCandidatePosition<'_>],
) -> RuntimeResult<()> {
    let transactions = block["transactions"]
        .as_array()
        .ok_or(RuntimeError::ResponseWithheld)?;
    if header(block, block_number)?.hash != block_hash.as_str()
        || candidates.iter().any(|candidate| {
            let index = usize::try_from(candidate.transaction_index).ok();
            index
                .and_then(|index| transactions.get(index))
                .and_then(Value::as_str)
                != Some(format!("0x{}", candidate.transaction_hash.as_str()).as_str())
        })
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    Ok(())
}

impl VerifiedExplorerAnchor {
    /// Verify an entire block's candidate positions using the block's hash
    /// list. The caller derives sender and destination from the signed envelope.
    pub async fn verify_candidate_positions(
        &self,
        connection: &ConnectionLease,
        block_number: u64,
        block_hash: &Digest,
        candidates: &[ExplorerCandidatePosition<'_>],
        deadline: Instant,
        revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
    ) -> RuntimeResult<()> {
        if candidates.is_empty()
            || block_number > self.block_number
            || (block_number == self.block_number && block_hash != &self.block_hash)
            || provider_source(connection)? != &self.source
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let request_digest = observation_id();
        let mut rpc = ObservationRpc {
            connection,
            request_digest: &request_digest,
            deadline,
            revalidate,
            exchanges: Vec::new(),
            maximum_calls: 1,
            maximum_depth: RESPONSE_DEPTH,
            purpose: PURPOSE,
        };
        let block = rpc
            .rpc_with_response_limit(
                BLOCK_BY_NUMBER,
                json!([format!("0x{block_number:x}"), false]),
                HEADER_BYTES,
            )
            .await?;
        check_canonical_positions(&block, block_number, block_hash, candidates)?;
        if provider_source(connection)? != &self.source
            || now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)? >= self.source.valid_until_ms
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        revalidate()
    }

    async fn read_occurrence(
        &self,
        connection: &ConnectionLease,
        occurrence: &ExplorerOccurrence<'_>,
        deadline: Instant,
        revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
        method: &'static str,
        limit: usize,
    ) -> RuntimeResult<Value> {
        if occurrence.block_number > self.block_number
            || (occurrence.block_number == self.block_number
                && occurrence.block_hash != &self.block_hash)
            || provider_source(connection)? != &self.source
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let request_digest = observation_id();
        let mut rpc = ObservationRpc {
            connection,
            request_digest: &request_digest,
            deadline,
            revalidate,
            exchanges: Vec::new(),
            maximum_calls: 2,
            maximum_depth: RESPONSE_DEPTH,
            purpose: PURPOSE,
        };
        let result = rpc
            .exchange_group(vec![
                (
                    BLOCK_BY_NUMBER,
                    json!([format!("0x{:x}", occurrence.block_number), false]),
                    HEADER_BYTES,
                    RESPONSE_DEPTH,
                ),
                (
                    method,
                    json!([format!("0x{}", occurrence.transaction_hash.as_str())]),
                    limit,
                    RESPONSE_DEPTH,
                ),
            ])
            .await?;
        let [(block, _), (value, _)] =
            <[_; 2]>::try_from(result).map_err(|_| RuntimeError::ResponseWithheld)?;
        check_canonical_positions(
            &block,
            occurrence.block_number,
            occurrence.block_hash,
            &[ExplorerCandidatePosition {
                transaction_hash: occurrence.transaction_hash,
                transaction_index: occurrence.transaction_index,
            }],
        )?;
        if value["blockHash"].as_str()
            != Some(format!("0x{}", occurrence.block_hash.as_str()).as_str())
            || quantity_u64(&value["blockNumber"])? != occurrence.block_number
            || quantity_u64(&value["transactionIndex"])? != occurrence.transaction_index
            || provider_source(connection)? != &self.source
            || now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)? >= self.source.valid_until_ms
        {
            return Err(RuntimeError::ResponseWithheld);
        }
        revalidate()?;
        Ok(value)
    }

    /// Fetch only a requested candidate. The caller verifies its block-list
    /// position before it can use the transaction as a canonical occurrence.
    pub async fn transaction_by_hash(
        &self,
        connection: &ConnectionLease,
        hash: &Digest,
        deadline: Instant,
        revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
    ) -> RuntimeResult<Option<Value>> {
        if provider_source(connection)? != &self.source {
            return Err(RuntimeError::GenerationMismatch);
        }
        let request_digest = observation_id();
        let mut rpc = ObservationRpc {
            connection,
            request_digest: &request_digest,
            deadline,
            revalidate,
            exchanges: Vec::new(),
            maximum_calls: 1,
            maximum_depth: RESPONSE_DEPTH,
            purpose: PURPOSE,
        };
        let hash = format!("0x{}", hash.as_str());
        let value = rpc
            .rpc_with_response_limit(TRANSACTION_BY_HASH, json!([hash]), TRANSACTION_BYTES)
            .await?;
        if provider_source(connection)? != &self.source
            || now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)? >= self.source.valid_until_ms
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        revalidate()?;
        if value.is_null() {
            return Ok(None);
        }
        if value["hash"].as_str() != Some(hash.as_str()) {
            return Err(RuntimeError::ResponseWithheld);
        }
        Ok(Some(value))
    }

    pub async fn receipt_after_parent_authorization(
        &self,
        connection: &ConnectionLease,
        occurrence: &ExplorerOccurrence<'_>,
        deadline: Instant,
        revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
    ) -> RuntimeResult<Value> {
        let value = self
            .read_occurrence(
                connection,
                occurrence,
                deadline,
                revalidate,
                RECEIPT_BY_HASH,
                RECEIPT_BYTES,
            )
            .await?;
        if value["transactionHash"].as_str()
            != Some(format!("0x{}", occurrence.transaction_hash.as_str()).as_str())
        {
            return Err(RuntimeError::ResponseWithheld);
        }
        Ok(value)
    }
}
