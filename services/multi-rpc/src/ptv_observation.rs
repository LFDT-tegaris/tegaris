//! Independent, read-only PTV admission observation through a qualified pinned
//! provider. This proof has no broadcast, Fact signing or disclosure authority.
use crate::{
    observation_rpc::ObservationRpc,
    provider_connection::{ConnectionLease, ConnectionRecord},
    signed_transaction::SignedTransaction,
    source_header::SourceBlockHeader,
    write_preflight::{hex, quantity_u64, rpc_hash},
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult, canonical_bytes};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::Instant;

pub(crate) const PTV_OBSERVATION_PURPOSE: &str = "ptv-fact-verification";

#[derive(Serialize)]
pub struct PtvTransactionQuery {
    pub chain_id: u64,
    pub genesis_hash: Digest,
    pub transaction_hash: [u8; 32],
    pub sender: [u8; 20],
    pub nonce: u64,
    pub destination: [u8; 20],
    pub block_number: u64,
    pub block_hash: Digest,
    pub transaction_index: u64,
    pub confirmations: u32,
}
impl PtvTransactionQuery {
    pub fn digest(&self) -> RuntimeResult<Digest> {
        canonical_bytes(&("openpc:ptv-transaction-observation-query:v1", self)).map(Digest::of)
    }
}
/// Only first admission observes the full payload. A retained proof never
/// supplies a new transaction or execution result.
pub enum PtvObservationKind<'a> {
    Admission,
    Retained { signed_predecessor: &'a str },
}
pub struct VerifiedPtvTransactionObservation {
    connection: ConnectionRecord,
    query_digest: Digest,
    payload: Option<(SignedTransaction, bool)>,
    head_number: u64,
    head_hash: Digest,
    completed_at_ms: u64,
    valid_until_ms: u64,
    evidence_digest: Digest,
}
impl VerifiedPtvTransactionObservation {
    pub fn connection(&self) -> &ConnectionRecord {
        &self.connection
    }
    pub fn admission_payload(&self) -> Option<&(SignedTransaction, bool)> {
        self.payload.as_ref()
    }
    pub fn head_number(&self) -> u64 {
        self.head_number
    }
    pub fn head_hash(&self) -> &Digest {
        &self.head_hash
    }
    pub fn completed_at_ms(&self) -> u64 {
        self.completed_at_ms
    }
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
    pub fn digest(&self) -> &Digest {
        &self.evidence_digest
    }
    pub fn validate(
        &self,
        query: &PtvTransactionQuery,
        connection: &ConnectionRecord,
        now_ms: u64,
    ) -> RuntimeResult<()> {
        if self.query_digest != query.digest()?
            || &self.connection != connection
            || now_ms < self.completed_at_ms
            || now_ms >= self.valid_until_ms
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
}
pub async fn observe_ptv_transaction(
    connection: &ConnectionLease,
    query: &PtvTransactionQuery,
    kind: PtvObservationKind<'_>,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<VerifiedPtvTransactionObservation> {
    if query.chain_id == 0
        || query.block_number == 0
        || !(1..=64).contains(&query.confirmations)
        || query
            .block_number
            .checked_add(u64::from(query.confirmations) - 1)
            .is_none()
    {
        return Err(RuntimeError::InvalidInput);
    }
    revalidate()?;
    let started =
        crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let record = connection
        .record()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let expiry = record.valid_until_ms;
    let digest = query.digest()?;
    let mut rpc = ObservationRpc {
        connection,
        request_digest: &digest,
        deadline,
        revalidate,
        exchanges: Vec::new(),
        maximum_calls: 2 * query.confirmations as usize + 5,
        maximum_depth: 12,
        purpose: PTV_OBSERVATION_PURPOSE,
    };
    let mut budget: usize = 4 * 1_048_576;
    let hash = hex(&query.transaction_hash);
    let mut calls = vec![
        ("eth_chainId", json!([]), 1024, 12),
        ("eth_getBlockByNumber", json!(["0x0", false]), 131072, 12),
    ];
    let predecessor = match kind {
        PtvObservationKind::Admission => {
            calls.push(("eth_getTransactionByHash", json!([hash]), 524288, 12));
            calls.push(("eth_getTransactionReceipt", json!([hash]), 524288, 12));
            None
        }
        PtvObservationKind::Retained { signed_predecessor } => Some(signed_predecessor),
    };
    let values = rpc.exchange_group(calls).await?;
    for (_, size) in &values {
        budget = budget
            .checked_sub(*size)
            .ok_or(RuntimeError::BudgetExhausted)?;
    }
    let [(chain, _), (genesis, _), rest @ ..] = values.as_slice() else {
        return Err(RuntimeError::ResponseWithheld);
    };
    if quantity_u64(chain)? != query.chain_id
        || genesis["number"] != "0x0"
        || genesis["hash"] != rpc_hash(&query.genesis_hash)
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let payload = match (predecessor, rest) {
        (Some(_), []) => None,
        (None, [(value, _), (receipt, _)]) => {
            let transaction = SignedTransaction::from_rpc_response(value)
                .map_err(|_| RuntimeError::ResponseWithheld)?;
            if transaction.hash() != &query.transaction_hash
                || transaction.signer() != &query.sender
                || transaction.chain_id() != query.chain_id
                || transaction.nonce() != query.nonce
                || transaction.destination() != Some(&query.destination)
                || !location_matches(value, query)?
            {
                return Err(RuntimeError::ResponseWithheld);
            }
            let execution = match quantity_u64(&receipt["status"])? {
                0 => false,
                1 => true,
                _ => return Err(RuntimeError::ResponseWithheld),
            };
            if receipt["transactionHash"] != hash
                || receipt["from"] != hex(&query.sender)
                || receipt["to"] != hex(&query.destination)
                || !location_matches(receipt, query)?
            {
                return Err(RuntimeError::ResponseWithheld);
            }
            Some((transaction, execution))
        }
        _ => return Err(RuntimeError::ResponseWithheld),
    };
    let mut headers: Vec<SourceBlockHeader> = Vec::new();
    for offset in 0..query.confirmations {
        let number = query.block_number + u64::from(offset);
        let value = rpc
            .rpc_with_response_budget(
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), false]),
                131072,
                &mut budget,
            )
            .await?;
        let header = SourceBlockHeader::decode(&value, number)
            .map_err(|_| RuntimeError::ResponseWithheld)?;
        if header.timestamp_seconds > started / 1000
            || (offset == 0 && header.hash != query.block_hash.as_str())
            || headers.last().is_some_and(|prior| {
                header.parent_hash != prior.hash
                    || header.timestamp_seconds < prior.timestamp_seconds
            })
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if offset == 0 {
            let values = value["transactions"]
                .as_array()
                .filter(|v| v.len() <= 4096)
                .ok_or(RuntimeError::ResponseWithheld)?;
            if values.get(
                usize::try_from(query.transaction_index)
                    .map_err(|_| RuntimeError::ResponseWithheld)?,
            ) != Some(&json!(hash))
                || values.iter().filter(|v| **v == json!(hash)).count() != 1
            {
                return Err(RuntimeError::ResponseWithheld);
            }
        }
        headers.push(header);
    }
    for prior in &headers {
        let value = rpc
            .rpc_with_response_budget(
                "eth_getBlockByNumber",
                json!([format!("0x{:x}", prior.number), false]),
                131072,
                &mut budget,
            )
            .await?;
        let current = SourceBlockHeader::decode(&value, prior.number)
            .map_err(|_| RuntimeError::ResponseWithheld)?;
        if current.hash != prior.hash
            || current.parent_hash != prior.parent_hash
            || current.state_root != prior.state_root
            || current.timestamp_seconds != prior.timestamp_seconds
        {
            return Err(RuntimeError::GenerationMismatch);
        }
    }
    revalidate()?;
    let completed =
        crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if completed < started || completed >= expiry || Instant::now() >= deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    let head = headers.last().ok_or(RuntimeError::ResponseWithheld)?;
    let head_hash = Digest::parse(&head.hash).map_err(|_| RuntimeError::ResponseWithheld)?;
    let evidence = if let Some(predecessor) = predecessor {
        Digest::of(canonical_bytes(&(
            "openpc:ptv-retained-inclusion:v1",
            predecessor,
            &record,
            &digest,
            head.number,
            &head_hash,
            started,
            completed,
            expiry,
            &rpc.exchanges,
        ))?)
    } else {
        let execution = payload.as_ref().ok_or(RuntimeError::ResponseWithheld)?.1;
        Digest::of(canonical_bytes(&(
            "openpc:independent-ptv-transaction-observation:v1",
            &record,
            &digest,
            execution,
            head.number,
            &head_hash,
            started,
            completed,
            expiry,
            &rpc.exchanges,
        ))?)
    };
    Ok(VerifiedPtvTransactionObservation {
        connection: record.clone(),
        query_digest: digest,
        payload,
        head_number: head.number,
        head_hash,
        completed_at_ms: completed,
        valid_until_ms: expiry,
        evidence_digest: evidence,
    })
}
fn location_matches(value: &Value, query: &PtvTransactionQuery) -> RuntimeResult<bool> {
    Ok(quantity_u64(&value["blockNumber"])? == query.block_number
        && value["blockHash"] == rpc_hash(&query.block_hash)
        && quantity_u64(&value["transactionIndex"])? == query.transaction_index)
}

/// Check the canonical block commitments of previously admitted occurrences.
/// Anchor at the highest covered block, then read it again after checking newly
/// admitted heights. An unchanged block hash commits to its entire ancestry.
pub async fn observe_ptv_coverage(
    connection: &ConnectionLease,
    chain_id: u64,
    genesis: &Digest,
    anchors: &std::collections::BTreeMap<u64, String>,
    confirmations: u32,
    deadline: Instant,
    revalidate: &(dyn Fn() -> RuntimeResult<()> + Sync),
) -> RuntimeResult<(Digest, String)> {
    if !(1..=64).contains(&confirmations) || anchors.len() > 4096 {
        return Err(RuntimeError::InvalidInput);
    }
    let digest = Digest::of(canonical_bytes(&(
        "openpc:ptv-canonical-coverage:v1",
        chain_id,
        genesis,
        anchors,
        confirmations,
    ))?);
    let mut rpc = ObservationRpc {
        connection,
        request_digest: &digest,
        deadline,
        revalidate,
        exchanges: Vec::new(),
        maximum_calls: anchors.len() + confirmations as usize + 4,
        maximum_depth: 12,
        purpose: PTV_OBSERVATION_PURPOSE,
    };
    let identity = rpc
        .exchange_group(vec![
            ("eth_chainId", json!([]), 1024, 12),
            ("eth_getBlockByNumber", json!(["0x0", false]), 131072, 12),
        ])
        .await?;
    if quantity_u64(&identity[0].0)? != chain_id
        || identity[1].0["number"] != "0x0"
        || identity[1].0["hash"] != rpc_hash(genesis)
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let started =
        crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let mut confirmed_hash = genesis.as_str().to_owned();
    if let Some((&height, expected)) = anchors.last_key_value() {
        let mut parent = None;
        for offset in 0..confirmations {
            let n = height
                .checked_add(u64::from(offset))
                .ok_or(RuntimeError::InvalidInput)?;
            let value = rpc
                .rpc_with_response_limit(
                    "eth_getBlockByNumber",
                    json!([format!("0x{n:x}"), false]),
                    131072,
                )
                .await?;
            let header =
                SourceBlockHeader::decode(&value, n).map_err(|_| RuntimeError::ResponseWithheld)?;
            if header.timestamp_seconds > started / 1000
                || (offset == 0 && expected.strip_prefix("0x") != Some(header.hash.as_str()))
                || parent.as_ref().is_some_and(|p| p != &header.parent_hash)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            parent = Some(header.hash);
        }
        let keys = anchors
            .keys()
            .copied()
            .filter(|n| *n != height)
            .collect::<Vec<_>>();
        for group in keys.chunks(4) {
            let calls = group
                .iter()
                .map(|n| ("eth_getBlockByNumber", json!([format!("0x{n:x}"), false])))
                .collect();
            let responses = rpc.rpc_batch_limited(calls, 131072).await?;
            for (&n, (value, _)) in group.iter().zip(responses) {
                let header = SourceBlockHeader::decode(&value, n)
                    .map_err(|_| RuntimeError::ResponseWithheld)?;
                if anchors[&n].strip_prefix("0x") != Some(header.hash.as_str())
                    || header.timestamp_seconds > started / 1000
                {
                    return Err(RuntimeError::GenerationMismatch);
                }
            }
        }
        let last = height + (u64::from(confirmations) - 1);
        let value = rpc
            .rpc_with_response_limit(
                "eth_getBlockByNumber",
                json!([format!("0x{last:x}"), false]),
                131072,
            )
            .await?;
        let header =
            SourceBlockHeader::decode(&value, last).map_err(|_| RuntimeError::ResponseWithheld)?;
        if Some(&header.hash) != parent.as_ref() {
            return Err(RuntimeError::GenerationMismatch);
        }
        confirmed_hash = header.hash;
    }
    revalidate()?;
    let record = connection
        .record()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    let now = crate::provider_connection::now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if now < started || now >= record.valid_until_ms || Instant::now() >= deadline {
        return Err(RuntimeError::BudgetExhausted);
    }
    Ok((
        Digest::of(canonical_bytes(&(
            &digest,
            record,
            started,
            now,
            &rpc.exchanges,
        ))?),
        confirmed_hash,
    ))
}
