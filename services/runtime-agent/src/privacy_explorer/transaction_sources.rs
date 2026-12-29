//! Produce only Core's bounded inputs for merging direct wallet and named
//! transaction matches. The index coverage and canonical anchor are owned
//! and admitted upstream. A derived position is never a disclosure grant.
use super::{
    paging::{ExplorerPaging, PageContext},
    read_request::TransactionSourcesRequest,
    reader_response::{NamedTransaction, ReaderError, TransactionSources},
    transaction_access::additional_human_occurrence,
    transaction_read::TransactionViewer,
    verified_wallets::MAXIMUM_EXPLORER_WALLETS,
};
use openpc_fact_service::facts::{FactRecord, FactSubject};
use pc_policy_core::ptv::PtvSubject;
use std::collections::BTreeSet;

/// The records are the requested named page plus one lookahead from the
/// verified complete range, already sorted by descending block and index.
pub fn transaction_sources(
    request: &TransactionSourcesRequest,
    viewer: &TransactionViewer<'_>,
    records: &[&FactRecord],
    now_ms: i64,
    context: &PageContext<'_>,
    paging: &ExplorerPaging,
) -> Result<TransactionSources, ReaderError> {
    // A standalone caller presenting raw records has no signed coverage.
    for record in records {
        let (start, end) = record
            .temporal_millis()
            .map_err(|_| ReaderError::TemporarilyUnavailable)?;
        if now_ms < start || now_ms >= end {
            return Err(ReaderError::TemporarilyUnavailable);
        }
    }
    project_sources(request, viewer, records, context, paging)
}

/// NamedHistory revalidates each occurrence through VerifiedPtvIndex::lookup_current.
/// That owner handles both ordinary and renewed signed coverage.
pub(super) fn project_sources(
    request: &TransactionSourcesRequest,
    viewer: &TransactionViewer<'_>,
    records: &[&FactRecord],
    context: &PageContext<'_>,
    paging: &ExplorerPaging,
) -> Result<TransactionSources, ReaderError> {
    use ReaderError::TemporarilyUnavailable;
    if let Some(revision) = &request.revision {
        paging.verify_history_revision(context, revision)?;
    }
    if viewer.wallet_addresses.is_empty() {
        return Err(ReaderError::WalletRequired);
    }
    let wallets = viewer.wallet_addresses.iter().collect::<BTreeSet<_>>();
    if wallets.len() != viewer.wallet_addresses.len()
        || wallets.len() > MAXIMUM_EXPLORER_WALLETS
        || records.len() > request.limit.saturating_add(1)
    {
        return Err(TemporarilyUnavailable);
    }
    let wallets = wallets
        .into_iter()
        .map(|address| {
            format!(
                "0x{}",
                address
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )
        })
        .collect();

    let mut previous = request
        .before
        .as_ref()
        .map(|before| (before.block_number, before.tx_index));
    let mut hashes = BTreeSet::new();
    let mut named = Vec::with_capacity(records.len().min(request.limit));
    let human = PtvSubject::Human {
        identity_subject_id: viewer.human_id.into(),
    };
    let participant = format!("urn:openpc:participant:{}", viewer.participant_id);
    let privacy = format!("urn:openpc:privacy-domain:{}", viewer.privacy_domain_id);
    for record in records {
        let identity = &record.identity;
        let anchor = &identity.chain_anchor;
        let FactSubject::TransactionVisibility {
            transaction_hash, ..
        } = &identity.typed_subject
        else {
            return Err(TemporarilyUnavailable);
        };
        let Some(index) = anchor.transaction_index else {
            return Err(TemporarilyUnavailable);
        };
        let position = (anchor.block_height, index);
        if additional_human_occurrence(record, &human) != Some(true)
            || identity.participant_id != participant
            || identity.privacy_domain_id.as_deref() != Some(privacy.as_str())
            || anchor.chain_id != viewer.chain_id
            || anchor.genesis_hash != viewer.genesis_hash
            || anchor.network_id != viewer.network_id
            || anchor.log_index.is_some()
            || previous.is_some_and(|before| before <= position)
            || !hashes.insert(transaction_hash)
            || anchor.block_height > request.anchor.block_number
            || (anchor.block_height == request.anchor.block_number
                && anchor.block_hash != request.anchor.block_hash)
        {
            return Err(TemporarilyUnavailable);
        }
        previous = Some(position);
        if named.len() < request.limit {
            named.push(NamedTransaction {
                hash: transaction_hash.clone(),
                block_number: anchor.block_height.to_string(),
                block_hash: anchor.block_hash.clone(),
                tx_index: index.to_string(),
            });
        }
    }
    Ok(TransactionSources {
        wallets,
        named,
        more_named: records.len() > request.limit,
        revision: paging.history_revision(context)?,
    })
}
