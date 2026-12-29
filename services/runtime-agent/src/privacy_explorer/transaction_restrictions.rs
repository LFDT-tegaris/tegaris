//! Transaction prohibitions can narrow the Explorer summary. They never
//! establish a grant or require a method invocation permission.
use super::{
    chain_read::unavailable,
    event_bindings::binding_matches_chain,
    reader_response::ReaderError,
    transaction_access::{TransactionClassification, WalletAddress},
    transaction_read::TransactionViewer,
};
use crate::target_state::{ExplorerIdentityLease, ExplorerInstalledPolicies};
use openpc_fact_service::facts::FactSubject;
use pc_policy_core::{
    rpc_policy::RpcEffect,
    visibility_policy::{TRANSACTION_READ_PURPOSE, VisibilitySelector, VisibilitySubject},
    wallet_rpc::wallet_address,
};

pub(super) fn denied(
    lease: &ExplorerIdentityLease<'_>,
    policies: &ExplorerInstalledPolicies,
    viewer: &TransactionViewer<'_>,
    destination: Option<WalletAddress>,
    classification: &TransactionClassification<'_>,
) -> Result<bool, ReaderError> {
    let active = lease.active();
    let signed = if let TransactionClassification::Named(record) = classification {
        let FactSubject::TransactionVisibility {
            runtime_binding_id,
            runtime_binding_revision,
            contract_method_policy_id,
            ..
        } = &record.identity.typed_subject else {
            return Err(ReaderError::TemporarilyUnavailable);
        };
        if active.denies_any_scope([runtime_binding_id.as_str(), contract_method_policy_id.as_str()]) {
            return Ok(true);
        }
        Some((runtime_binding_id, *runtime_binding_revision))
    } else {
        None
    };
    let principal = lease.human().map_err(unavailable)?.principal_id();
    for resource in &policies.visibility_resources {
        let VisibilitySelector::Transaction {
            runtime_binding_id,
            binding_revision,
        } = &resource.selector else {
            continue;
        };
        if resource.participant_id != viewer.participant_id
            || resource.privacy_domain_id != viewer.privacy_domain_id
        {
            continue;
        }
        let prohibited = active.denies_any_scope([runtime_binding_id.as_str()])
            || policies.visibility.iter().any(|policy| {
                policy.selector == resource.selector
                    && policy.effect == RpcEffect::Deny
                    && policy.purpose == TRANSACTION_READ_PURPOSE
                    && matches!(&policy.subject, VisibilitySubject::Principal { principal_id }
                        if principal_id == principal)
            });
        if !prohibited {
            continue;
        }
        if let Some((id, revision)) = signed {
            if id != runtime_binding_id || binding_revision.parse::<u64>().ok() != Some(revision) {
                continue;
            }
        } else {
            // No signed binding. Use the qualified destination only to withhold,
            // never to infer an ordinary transaction or select a historical ABI.
            let Some(destination) = destination else { continue };
            let binding = resource.contract_binding.as_ref()
                .ok_or(ReaderError::TemporarilyUnavailable)?;
            if !binding_matches_chain(binding, viewer.chain_id, viewer.network_id, viewer.genesis_hash)
                || wallet_address(&binding.contract_address).map_err(unavailable)? != destination
            {
                continue;
            }
        }
        return Ok(true);
    }
    Ok(false)
}
