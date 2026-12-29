//! Apply one transaction rule to a trusted occurrence from the serving chain
//! owner and verify any matching hints supplied by the OpenOS index.
use super::{
    read_request::{FinalizedAnchor, TransactionCandidate, TransactionsRequest},
    reader_response::{ReaderError, TransactionSummary},
    transaction_access::{
        CanonicalTransaction, SummaryPermission, TransactionAccess, TransactionClassification,
        WalletAddress, authorize_transaction,
    },
};
use pc_policy_core::wallet_rpc::wallet_address;

pub struct TransactionViewer<'a> {
    pub human_id: &'a str,
    pub participant_id: &'a str,
    pub privacy_domain_id: &'a str,
    pub chain_id: &'a str,
    pub genesis_hash: &'a str,
    pub network_id: &'a str,
    pub wallet_addresses: &'a [WalletAddress],
    pub history_wallets: &'a [WalletAddress],
}

pub struct VerifiedTransaction<'a> {
    pub occurrence: CanonicalTransaction<'a>,
    pub classification: TransactionClassification<'a>,
    pub summary_permission: SummaryPermission,
}

pub enum TransactionLookup<'a> {
    /// The qualified provider observed no occurrence inside this anchor and
    /// current named PTV authority does not contradict that result.
    KnownAbsent,
    Found(VerifiedTransaction<'a>),
}

pub fn visible_transaction<'a>(
    viewer: &TransactionViewer<'_>,
    anchor: &FinalizedAnchor,
    hash: &str,
    candidate: Option<&TransactionCandidate>,
    trusted: TransactionLookup<'a>,
) -> Result<Option<CanonicalTransaction<'a>>, ReaderError> {
    let TransactionLookup::Found(trusted) = trusted else {
        return if candidate.is_none() {
            Ok(None)
        } else {
            Err(ReaderError::TemporarilyUnavailable)
        };
    };
    let tx = &trusted.occurrence;
    if tx.transaction_hash != hash
        || tx.participant_id != viewer.participant_id
        || tx.privacy_domain_id != viewer.privacy_domain_id
        || tx.chain_id != viewer.chain_id
        || tx.genesis_hash != viewer.genesis_hash
        || tx.network_id != viewer.network_id
        || tx.block_height > anchor.block_number
        || (tx.block_height == anchor.block_number && tx.block_hash != anchor.block_hash)
    {
        return Err(ReaderError::TemporarilyUnavailable);
    }
    let candidate = candidate.ok_or(ReaderError::TemporarilyUnavailable)?;
    if !matches_occurrence(candidate, tx) {
        return Err(ReaderError::TemporarilyUnavailable);
    }
    match authorize_transaction(
        tx,
        trusted.classification,
        trusted.summary_permission,
        viewer.human_id,
        viewer.wallet_addresses,
        viewer.history_wallets,
    ) {
        TransactionAccess::Allowed => Ok(Some(trusted.occurrence)),
        TransactionAccess::Hidden => Ok(None),
        TransactionAccess::WalletRequired => Err(ReaderError::WalletRequired),
        TransactionAccess::Unavailable => Err(ReaderError::TemporarilyUnavailable),
    }
}

fn matches_occurrence(candidate: &TransactionCandidate, actual: &CanonicalTransaction<'_>) -> bool {
    candidate.hash == actual.transaction_hash
        && candidate.block_number == actual.block_height
        && candidate.block_hash == actual.block_hash
        && candidate.tx_index == actual.transaction_index
        && wallet_address(&candidate.from).is_ok_and(|address| address == actual.sender)
        && match (&candidate.to, actual.destination) {
            (Some(indexed), Some(approved)) => {
                wallet_address(indexed).is_ok_and(|address| address == approved)
            }
            (None, None) => true,
            _ => false,
        }
}

/// Invoke after verifying the finalized anchor and requested transactions,
/// and checking the revision for a history batch.
pub fn transaction_summaries<'a>(
    viewer: &TransactionViewer<'_>,
    request: &'a TransactionsRequest,
    lookup: impl Fn(
        &str,
        Option<&'a TransactionCandidate>,
    ) -> Result<TransactionLookup<'a>, ReaderError>,
) -> Result<Vec<TransactionSummary>, ReaderError> {
    let read = |anchor: &FinalizedAnchor,
                hash: &str,
                candidate: Option<&'a TransactionCandidate>|
     -> Result<Option<TransactionSummary>, ReaderError> {
        let trusted = lookup(hash, candidate)?;
        let result = visible_transaction(viewer, anchor, hash, candidate, trusted)?;
        Ok(result.map(|entry| TransactionSummary {
            hash: entry.transaction_hash.to_owned(),
            block_number: entry.block_height.to_string(),
        }))
    };
    match request {
        TransactionsRequest::Exact {
            hash,
            anchor,
            candidates,
        } => Ok(read(anchor, hash, candidates.first())?
            .into_iter()
            .collect()),
        TransactionsRequest::Page {
            anchor, candidates, ..
        } => {
            let mut summaries = Vec::with_capacity(candidates.len());
            for row in candidates {
                summaries.extend(read(anchor, &row.hash, Some(row))?);
            }
            Ok(summaries)
        }
    }
}
