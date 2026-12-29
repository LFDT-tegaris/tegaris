//! Optional Explorer companion in signed human Identity content.
use super::{
    module_binding::{PublishedInstallation, VerifiedPublishedInstallation},
    transaction_access::WalletAddress,
};
use crate::identity_wallet::{MAXIMUM_WALLET_ASSOCIATIONS, WalletAssociations};
use pc_policy_core::{
    identity_context::RuntimeIdentityContext,
    wallet_rpc::{positive_u64, wallet_address},
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const EXPLORER_WALLET_SOURCE: &str = "explorer_wallet_verifications";
pub const MAXIMUM_EXPLORER_WALLETS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletVerification {
    principal_id: String,
    identity_subject_id: String,
    wallet_binding_id: String,
    binding_epoch: String,
    chain_id: String,
    wallet_address: String,
    #[serde(default)]
    direct_history: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletSource {
    installation: PublishedInstallation,
    target_id: String,
    chain_id: String,
    verifications: Vec<WalletVerification>,
}

pub(crate) struct ExplorerVerifiedWallets {
    pub(crate) installation: VerifiedPublishedInstallation,
    chain_id: u64,
    addresses: Vec<WalletAddress>,
    history_addresses: Vec<WalletAddress>,
    binding_epochs: BTreeMap<String, u64>,
}

impl ExplorerVerifiedWallets {
    pub(crate) fn load(
        source: &Value,
        context: &RuntimeIdentityContext,
        principal: &str,
        identity_subject: &str,
        wallets: &WalletAssociations,
    ) -> RuntimeResult<Self> {
        let source: WalletSource =
            serde_json::from_value(source.clone()).map_err(|_| RuntimeError::InvalidInput)?;
        if source.target_id != context.target_runtime_id
            || source.verifications.len() > MAXIMUM_WALLET_ASSOCIATIONS
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let chain_id = positive_u64(&source.chain_id)?;
        let mut binding_epochs = BTreeMap::new();
        let mut history_addresses = Vec::new();
        let mut addresses = BTreeSet::new();
        for claim in source.verifications {
            if claim.principal_id != principal
                || claim.identity_subject_id != identity_subject
                || claim.chain_id != source.chain_id
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
            let address = wallet_address(&claim.wallet_address)?;
            let epoch = positive_u64(&claim.binding_epoch)?;
            wallets.require_binding(&claim.wallet_binding_id, epoch, chain_id, &address)?;
            if claim.direct_history {
                history_addresses.push(address);
            }
            if !addresses.insert(address)
                || binding_epochs
                    .insert(claim.wallet_binding_id, epoch)
                    .is_some()
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
        Ok(Self {
            installation: source.installation.verify(
                &context.participant_id,
                &context.privacy_domain_id,
                &context.target_runtime_id,
                chain_id,
            )?,
            chain_id,
            history_addresses,
            addresses: addresses.into_iter().collect(),
            binding_epochs,
        })
    }

    pub(crate) fn binding_epochs(
        &self,
        expected_binding: &[u8; 32],
        chain_id: u64,
    ) -> RuntimeResult<&BTreeMap<String, u64>> {
        self.addresses(expected_binding, chain_id)?;
        Ok(&self.binding_epochs)
    }

    pub(crate) fn history_addresses(
        &self,
        expected_binding: &[u8; 32],
        chain_id: u64,
    ) -> RuntimeResult<&[WalletAddress]> {
        self.addresses(expected_binding, chain_id)?;
        Ok(&self.history_addresses)
    }

    pub(crate) fn addresses(
        &self,
        expected_binding: &[u8; 32],
        chain_id: u64,
    ) -> RuntimeResult<&[WalletAddress]> {
        if !self.installation.matches_binding(expected_binding) || self.chain_id != chain_id {
            return Err(RuntimeError::GenerationMismatch);
        }
        if self.addresses.len() > MAXIMUM_EXPLORER_WALLETS {
            return Err(RuntimeError::BudgetExhausted);
        }
        Ok(&self.addresses)
    }
}
