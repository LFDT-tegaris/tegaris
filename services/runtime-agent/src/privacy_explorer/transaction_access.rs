use openpc_fact_service::facts::{FactObject, FactRecord, FactSubject};
use pc_policy_core::ptv::PtvSubject;

pub type WalletAddress = [u8; 20];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SummaryPermission {
    Allowed,
    Denied,
    Unavailable,
}

pub enum TransactionClassification<'a> {
    /// There is no named grant in the current installed PTV authority.
    /// This says nothing about how the transaction was submitted.
    NoNamedGrant,
    /// This record came from the installed, current PTV source for the target.
    Named(&'a FactRecord),
    Unavailable,
}

pub struct CanonicalTransaction<'a> {
    pub participant_id: &'a str,
    pub privacy_domain_id: &'a str,
    pub chain_id: &'a str,
    pub genesis_hash: &'a str,
    pub network_id: &'a str,
    pub block_height: u64,
    pub block_hash: &'a str,
    pub transaction_hash: &'a str,
    pub transaction_index: u64,
    pub sender: WalletAddress,
    pub destination: Option<WalletAddress>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionAccess {
    Allowed,
    Hidden,
    WalletRequired,
    Unavailable,
}

fn explicit_human_occurrence(
    canonical: &CanonicalTransaction<'_>,
    record: &FactRecord,
    human: &PtvSubject,
) -> Option<bool> {
    let identity = &record.identity;
    let anchor = &identity.chain_anchor;
    if !matches!(&identity.typed_subject, FactSubject::TransactionVisibility { transaction_hash, .. }
        if transaction_hash == canonical.transaction_hash)
        || identity.participant_id != format!("urn:openpc:participant:{}", canonical.participant_id)
        || identity.privacy_domain_id.as_deref()
            != Some(format!("urn:openpc:privacy-domain:{}", canonical.privacy_domain_id).as_str())
        || anchor.chain_id != canonical.chain_id
        || anchor.genesis_hash != canonical.genesis_hash
        || anchor.network_id != canonical.network_id
        || anchor.transaction_index != Some(canonical.transaction_index)
        || anchor.log_index.is_some()
        || anchor.block_height != canonical.block_height
        || anchor.block_hash != canonical.block_hash
    {
        return None;
    }
    additional_human_occurrence(record, human)
}

pub(super) fn additional_human_occurrence(record: &FactRecord, human: &PtvSubject) -> Option<bool> {
    let FactObject::TransactionViewers {
        sender, viewers, ..
    } = &record.value
    else {
        return None;
    };
    // The normalized list contains the sender even when they declared no
    // audience. Their wallet can qualify directly, but the implicit name
    // must not keep granting access after that wallet is removed.
    Some(human != sender && viewers.binary_search(human).is_ok())
}

/// Shared rule for every transaction summary and historical event parent.
/// The caller admits the finalized occurrence from the chain owner and checks
/// current viewer, installation and wallet revisions before calling this rule.
pub fn authorize_transaction(
    canonical: &CanonicalTransaction<'_>,
    classification: TransactionClassification<'_>,
    summary: SummaryPermission,
    human_id: &str,
    verified_wallets: &[WalletAddress],
    history_wallets: &[WalletAddress],
) -> TransactionAccess {
    if verified_wallets.is_empty() {
        return TransactionAccess::WalletRequired;
    }
    match summary {
        SummaryPermission::Denied => return TransactionAccess::Hidden,
        SummaryPermission::Unavailable => return TransactionAccess::Unavailable,
        SummaryPermission::Allowed => {}
    }
    let named = match classification {
        TransactionClassification::NoNamedGrant => false,
        TransactionClassification::Unavailable => return TransactionAccess::Unavailable,
        TransactionClassification::Named(record) => {
            let human = PtvSubject::Human {
                identity_subject_id: human_id.into(),
            };
            let Some(named) = explicit_human_occurrence(canonical, record, &human) else {
                return TransactionAccess::Unavailable;
            };
            named
        }
    };
    let direct = verified_wallets.iter().any(|wallet| {
        history_wallets.contains(wallet)
            && (wallet == &canonical.sender || canonical.destination.as_ref() == Some(wallet))
    });
    if named || direct {
        TransactionAccess::Allowed
    } else {
        TransactionAccess::Hidden
    }
}
