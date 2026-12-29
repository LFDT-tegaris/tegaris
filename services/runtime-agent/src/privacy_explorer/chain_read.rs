//! Verify Explorer positions and signed transactions against the qualified
//! provider. Named grants are resolved separately from the PTV publication.
use super::{
    read_request::{FinalizedAnchor, TransactionCandidate},
    reader_http::ExplorerRequestAuthority,
    reader_response::ReaderError,
};
use futures::{StreamExt, TryStreamExt, stream};
use openpc_multi_rpc::{
    explorer_source::{
        ExplorerCandidatePosition, ExplorerOccurrence, ExplorerProviderCapabilities,
        ExplorerProviderScope, VerifiedExplorerAnchor, verify_explorer_anchor,
    },
    provider_connection::ConnectionLease,
    signed_transaction::SignedTransaction,
};
use pc_policy_core::event_stream::record::quantity;
use pc_runtime_types::{Digest, RuntimeError};
use serde_json::Value;
use std::{collections::BTreeMap, time::Duration};
use tokio::time::Instant;

const PROVIDER_CONCURRENCY: usize = 4;
const PROVIDER_DEADLINE: Duration = Duration::from_secs(10);

pub(super) fn unavailable(_: impl std::fmt::Debug) -> ReaderError {
    ReaderError::TemporarilyUnavailable
}

fn address(value: &[u8; 20]) -> String {
    use std::fmt::Write as _;
    let mut result = String::from("0x");
    for byte in value {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn eth_digest(hash: &str) -> Result<Digest, ReaderError> {
    Digest::parse(
        hash.strip_prefix("0x")
            .ok_or(ReaderError::TemporarilyUnavailable)?,
    )
    .map_err(unavailable)
}

pub struct ExplorerProviderRead<'a> {
    connection: &'a ConnectionLease,
    anchor: VerifiedExplorerAnchor,
    authority: ExplorerRequestAuthority<'a>,
    deadline: Instant,
    capabilities: ExplorerProviderCapabilities,
}

impl<'a> ExplorerProviderRead<'a> {
    pub async fn admit(
        connection: &'a ConnectionLease,
        authority: ExplorerRequestAuthority<'a>,
        anchor: &FinalizedAnchor,
        capabilities: ExplorerProviderCapabilities,
    ) -> Result<Self, ReaderError> {
        if !capabilities.block_headers {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        let registration = authority.registration();
        let deadline = Instant::now() + PROVIDER_DEADLINE;
        let anchor = verify_explorer_anchor(
            connection,
            ExplorerProviderScope {
                chain_id: registration.chain_id.get(),
                genesis: &registration.genesis_digest,
                anchor_number: anchor.block_number,
                anchor_hash: &eth_digest(&anchor.block_hash)?,
            },
            deadline,
            &|| {
                authority
                    .acquire()
                    .map(|_| ())
                    .map_err(|_| RuntimeError::Denied)
            },
        )
        .await
        .map_err(unavailable)?;
        Ok(Self {
            connection,
            anchor,
            authority,
            deadline,
            capabilities,
        })
    }

    /// OpenOS positions are hints. Verify each signed envelope, then group
    /// position checks by block so each hash list is fetched only once.
    pub async fn candidates(
        &self,
        hints: &[TransactionCandidate],
        exact_hash: Option<&str>,
    ) -> Result<Vec<TransactionCandidate>, ReaderError> {
        let hashes: Vec<_> = if hints.is_empty() {
            exact_hash.into_iter().map(str::to_owned).collect()
        } else {
            hints.iter().map(|hint| hint.hash.clone()).collect()
        };
        let observed = stream::iter(hashes)
            .map(|hash| self.candidate(hash))
            .buffered(PROVIDER_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await?;
        if !hints.is_empty()
            && hints.iter().zip(&observed).any(|(hint, candidate)| {
                candidate.as_ref().is_none_or(|candidate| candidate != hint)
            })
        {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        let observed = observed.into_iter().flatten().collect::<Vec<_>>();
        let mut blocks = BTreeMap::<_, Vec<_>>::new();
        for candidate in &observed {
            blocks
                .entry((candidate.block_number, eth_digest(&candidate.block_hash)?))
                .or_default()
                .push((eth_digest(&candidate.hash)?, candidate.tx_index));
        }
        stream::iter(blocks)
            .map(|((number, hash), candidates)| async move {
                let positions = candidates
                    .iter()
                    .map(|(hash, index)| ExplorerCandidatePosition {
                        transaction_hash: hash,
                        transaction_index: *index,
                    })
                    .collect::<Vec<_>>();
                self.anchor
                    .verify_candidate_positions(
                        self.connection,
                        number,
                        &hash,
                        &positions,
                        self.deadline,
                        &|| self.revalidate(),
                    )
                    .await
                    .map_err(unavailable)
            })
            .buffer_unordered(PROVIDER_CONCURRENCY)
            .try_collect::<Vec<()>>()
            .await?;
        Ok(observed)
    }

    fn revalidate(&self) -> Result<(), RuntimeError> {
        self.authority
            .acquire()
            .map(|_| ())
            .map_err(|_| RuntimeError::Denied)
    }

    async fn candidate(
        &self,
        hash: String,
    ) -> Result<Option<TransactionCandidate>, ReaderError> {
        if !self.capabilities.transaction {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        let Some(value) = self
            .anchor
            .transaction_by_hash(self.connection, &eth_digest(&hash)?, self.deadline, &|| {
                self.revalidate()
            })
            .await
            .map_err(unavailable)?
        else {
            return Ok(None);
        };
        let missing = ReaderError::TemporarilyUnavailable;
        let block = value.get("blockNumber").ok_or(missing)?;
        let block_hash = value.get("blockHash").ok_or(missing)?;
        let index = value.get("transactionIndex").ok_or(missing)?;
        if block.is_null() && block_hash.is_null() && index.is_null() {
            return Ok(None);
        }
        let block_number = quantity(block.as_str().ok_or(ReaderError::TemporarilyUnavailable)?)
            .map_err(unavailable)?;
        let block_hash = block_hash
            .as_str()
            .ok_or(ReaderError::TemporarilyUnavailable)?;
        let tx_index = quantity(index.as_str().ok_or(ReaderError::TemporarilyUnavailable)?)
            .map_err(unavailable)?;
        eth_digest(block_hash)?;
        if block_number > self.anchor.block_number {
            return Ok(None);
        }
        let signed = SignedTransaction::from_rpc_response(&value).map_err(unavailable)?;
        if signed.chain_id() != self.anchor.chain_id {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        Ok(Some(TransactionCandidate {
            hash,
            block_number,
            block_hash: block_hash.to_owned(),
            tx_index,
            from: address(signed.signer()),
            to: signed.destination().map(address),
        }))
    }

    pub async fn receipt(&self, candidate: &TransactionCandidate) -> Result<Value, ReaderError> {
        if !self.capabilities.receipt {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        self.anchor
            .receipt_after_parent_authorization(
                self.connection,
                &ExplorerOccurrence {
                    block_number: candidate.block_number,
                    block_hash: &eth_digest(&candidate.block_hash)?,
                    transaction_hash: &eth_digest(&candidate.hash)?,
                    transaction_index: candidate.tx_index,
                },
                self.deadline,
                &|| {
                    self.authority
                        .acquire()
                        .map(|_| ())
                        .map_err(|_| RuntimeError::Denied)
                },
            )
            .await
            .map_err(unavailable)
    }
}
