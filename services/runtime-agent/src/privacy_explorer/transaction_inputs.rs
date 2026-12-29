//! Resolve a canonical candidate and the original signed PTV record into the
//! shared transaction decision inputs. Absence needs positive source coverage.
use super::{
    chain_read::unavailable,
    read_request::TransactionCandidate,
    reader_http::NANOS_PER_MILLISECOND,
    reader_response::ReaderError,
    transaction_access::{
        CanonicalTransaction, SummaryPermission, TransactionClassification, WalletAddress,
    },
    transaction_read::{TransactionLookup, TransactionViewer, VerifiedTransaction},
};
use crate::target_state::{ExplorerIdentityLease, ExplorerInstalledPolicies, wall_clock_ns};
use openpc_fact_service::{CurrentPtvLookup, VerifiedPtvIndex};
use pc_policy_core::wallet_rpc::wallet_address;

pub(super) fn covered<R>(value: Option<R>) -> Result<R, ReaderError> {
    value.ok_or(ReaderError::TemporarilyUnavailable)
}

pub(super) struct TransactionScope<'a> {
    pub(super) human_id: String,
    pub(super) participant_id: String,
    pub(super) privacy_domain_id: String,
    pub(super) chain_id: String,
    pub(super) genesis_hash: String,
    pub(super) network_id: &'a str,
}

impl TransactionScope<'_> {
    pub(super) fn viewer<'a>(
        &'a self,
        wallets: &'a [WalletAddress],
        history_wallets: &'a [WalletAddress],
    ) -> TransactionViewer<'a> {
        TransactionViewer {
            human_id: &self.human_id,
            participant_id: &self.participant_id,
            privacy_domain_id: &self.privacy_domain_id,
            chain_id: &self.chain_id,
            genesis_hash: &self.genesis_hash,
            network_id: self.network_id,
            wallet_addresses: wallets,
            history_wallets,
        }
    }
}

pub(super) struct TransactionBatch<'a> {
    viewer: &'a TransactionViewer<'a>,
    ptv: Option<&'a VerifiedPtvIndex>,
    now_ms: u64,
    anchor_block: u64,
    summary: SummaryPermission,
}

impl<'a> TransactionBatch<'a> {
    pub(super) fn new(
        viewer: &'a TransactionViewer<'a>,
        ptv: Option<&'a VerifiedPtvIndex>,
        anchor_block: u64,
        summary: SummaryPermission,
    ) -> Result<Self, ReaderError> {
        Ok(Self {
            viewer,
            ptv,
            summary,
            anchor_block,
            now_ms: wall_clock_ns().map_err(unavailable)? / NANOS_PER_MILLISECOND,
        })
    }

    pub(super) fn lookup<'b>(
        &'b self,
        active: &ExplorerIdentityLease<'_>,
        policies: &ExplorerInstalledPolicies,
        hash: &str,
        candidate: Option<&'b TransactionCandidate>,
    ) -> Result<TransactionLookup<'b>, ReaderError> {
        let ptv = self.ptv.map(|ptv| ptv.lookup_current(hash, self.now_ms));
        let Some(candidate) = candidate else {
            return match ptv {
                None | Some(CurrentPtvLookup::AbsentFromIndex) => {
                    Ok(TransactionLookup::KnownAbsent)
                }
                Some(CurrentPtvLookup::Found(record))
                    if record.identity.chain_anchor.block_height > self.anchor_block =>
                {
                    Ok(TransactionLookup::KnownAbsent)
                }
                _ => Err(ReaderError::TemporarilyUnavailable),
            };
        };
        let classification = match ptv {
            Some(CurrentPtvLookup::Found(record)) => TransactionClassification::Named(record),
            None | Some(CurrentPtvLookup::AbsentFromIndex) => {
                TransactionClassification::NoNamedGrant
            }
            Some(CurrentPtvLookup::Unavailable) => return Err(ReaderError::TemporarilyUnavailable),
        };
        // Candidates reaching this point came from the qualified provider and
        // were checked against both the signed envelope and the chain position.
        let sender = wallet_address(&candidate.from).map_err(unavailable)?;
        let destination = candidate
            .to
            .as_deref()
            .map(wallet_address)
            .transpose()
            .map_err(unavailable)?;
        let viewer = self.viewer;
        Ok(TransactionLookup::Found(VerifiedTransaction {
            occurrence: CanonicalTransaction {
                participant_id: viewer.participant_id,
                privacy_domain_id: viewer.privacy_domain_id,
                chain_id: viewer.chain_id,
                genesis_hash: viewer.genesis_hash,
                network_id: viewer.network_id,
                block_height: candidate.block_number,
                block_hash: &candidate.block_hash,
                transaction_hash: &candidate.hash,
                transaction_index: candidate.tx_index,
                sender,
                destination,
            },
            summary_permission: if self.summary == SummaryPermission::Allowed
                && super::transaction_restrictions::denied(
                    active,
                    policies,
                    viewer,
                    destination,
                    &classification,
                )? {
                SummaryPermission::Denied
            } else {
                self.summary
            },
            classification,
        }))
    }

    pub(super) fn fact_expiry_ns(&self) -> u64 {
        // The verifier bounds legacy publications by every entry's deadline.
        // Renewed coverage has its own signed expiry for historical occurrences.
        self.ptv.map_or(u64::MAX, |ptv| {
            ptv.expires_at_ms().saturating_mul(NANOS_PER_MILLISECOND)
        })
    }
}
