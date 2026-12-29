//! A contract appears only after at least one current method or historical
//! Event definition qualifies for the viewer.
use super::{
    module_features::ExplorerFeature,
    paging::{ExplorerPaging, PageContext, PagePosition},
    read_request::PageRequest,
    reader_response::{ContractSummary, ReaderError, VisibleResult},
    release::ContractPurpose,
};
use crate::{ActiveCapsuleLease, identity_state::InstalledHuman};
use pc_policy_core::{
    contract_policy::explorer_abi::{PublicAbiItem, explorer_abi_function},
    invocation::ValidatedInvocationPolicy,
    invocation_capability::InvocationCapability,
    wallet_rpc::wallet_address,
};
use pc_runtime_types::{Digest, RuntimeError};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DefinitionDisclosure {
    Denied,
    View,
    ViewAndExport,
}

pub struct VisibleDefinition {
    abi: PublicAbiItem,
    exportable: bool,
    pub valid_until_ns: u64,
}

impl VisibleDefinition {
    pub fn from_allowed_event(
        abi: PublicAbiItem,
        disclosure: DefinitionDisclosure,
        valid_until_ns: u64,
    ) -> Result<Option<Self>, ReaderError> {
        if !matches!(abi, PublicAbiItem::Event { .. }) {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        Ok(Self::from_policy(abi, disclosure, valid_until_ns))
    }

    fn from_policy(
        abi: PublicAbiItem,
        disclosure: DefinitionDisclosure,
        valid_until_ns: u64,
    ) -> Option<Self> {
        match disclosure {
            DefinitionDisclosure::Denied => None,
            DefinitionDisclosure::View => Some(Self {
                abi,
                exportable: false,
                valid_until_ns,
            }),
            DefinitionDisclosure::ViewAndExport => Some(Self {
                abi,
                exportable: true,
                valid_until_ns,
            }),
        }
    }
}

/// Perform the viewer-specific checks before querying the ABI owner.
pub(super) fn method_access_until(
    active: &ActiveCapsuleLease<'_>,
    human: &InstalledHuman,
    policy: &ValidatedInvocationPolicy,
    risk_class: &str,
    now_ns: u64,
) -> Result<Option<u64>, ReaderError> {
    use ReaderError::TemporarilyUnavailable;
    let method = policy.artifact();
    if !method.active || method.rpc_denied {
        return Ok(None);
    }
    let Some(scope) = &method.actor_scope else {
        return Ok(None);
    };
    if scope
        .validate_context(&method.tenant_id, &method.privacy_domain_id)
        .is_err()
        || !human.matches_active_explorer_identity(
            human.principal_id(),
            &method.tenant_id,
            &method.privacy_domain_id,
        )
    {
        return Ok(None);
    }
    let identity = policy
        .configured_identity()
        .map_err(|_| TemporarilyUnavailable)?;
    let capability =
        InvocationCapability::for_method(&method.rpc_method).ok_or(TemporarilyUnavailable)?;
    let grants = match human.select_runtime_permissions(
        capability,
        identity.runtime_binding_id(),
        risk_class,
        now_ns,
    ) {
        Ok(grants) => grants,
        Err(RuntimeError::Denied) => return Ok(None),
        Err(_) => return Err(TemporarilyUnavailable),
    };
    let roles = method
        .method_required_roles
        .as_ref()
        .ok_or(TemporarilyUnavailable)?;
    if roles.is_empty() || roles.iter().any(|role| !grants.roles.contains(role)) {
        return Ok(None);
    }
    if !human
        .explorer_feature_enabled(ExplorerFeature::ContractMethods)
        .map_err(|_| TemporarilyUnavailable)?
    {
        return Ok(None);
    }
    if active.denies_any_scope([identity.runtime_binding_id()]) {
        return Ok(None);
    }
    active
        .require_allocation_current(now_ns)
        .map_err(|_| TemporarilyUnavailable)?;
    if !crate::allocation::method_definition_allowed(active, policy)
        .map_err(|_| TemporarilyUnavailable)?
    {
        return Ok(None);
    }
    Ok(Some(grants.valid_until_ns.min(active.expires_at_ns())))
}

pub(super) fn method_definition(
    policy: &ValidatedInvocationPolicy,
    approved_abi: &[u8],
    disclosure: DefinitionDisclosure,
    valid_until_ns: u64,
) -> Result<Option<VisibleDefinition>, ReaderError> {
    use ReaderError::TemporarilyUnavailable;
    let method = policy.artifact();
    if Digest::of(approved_abi) != method.abi_digest {
        return Err(TemporarilyUnavailable);
    }
    let abi = serde_json::from_slice(approved_abi).map_err(|_| TemporarilyUnavailable)?;
    let projected = explorer_abi_function(&abi, &method.canonical_signature, method.request_class)
        .map_err(|_| TemporarilyUnavailable)?;
    Ok(VisibleDefinition::from_policy(
        projected,
        disclosure,
        valid_until_ns,
    ))
}

pub struct ContractDefinitions {
    pub summary: ContractSummary,
    pub allowed: Vec<VisibleDefinition>,
}

impl ContractDefinitions {
    pub fn exact(
        self,
        address: [u8; 20],
        purpose: ContractPurpose,
    ) -> Result<VisibleResult, ReaderError> {
        if !wallet_address(&self.summary.address).is_ok_and(|approved| approved == address) {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        if self.allowed.is_empty() {
            return Err(ReaderError::NotFound);
        }
        let abi: Vec<_> = self
            .allowed
            .into_iter()
            .filter(|item| purpose == ContractPurpose::View || item.exportable)
            .map(|item| item.abi)
            .collect();
        if abi.is_empty() {
            return Err(ReaderError::AccessDenied);
        }
        Ok(VisibleResult::Contract {
            summary: self.summary,
            abi,
        })
    }
}

pub fn visible_contract_page(
    // The owner supplies one verified current version per address.
    entries: BTreeMap<[u8; 20], ContractDefinitions>,
    request: &PageRequest,
    paging: &ExplorerPaging,
    context: &PageContext<'_>,
) -> Result<VisibleResult, ReaderError> {
    let start = match request.cursor.as_deref() {
        None => None,
        Some(cursor) => match paging.read(context, cursor)? {
            PagePosition::Contract { address } => Some(address),
            PagePosition::Event { .. } => return Err(ReaderError::RestartPage),
        },
    };
    let mut eligible = entries.into_iter().filter(|(address, entry)| {
        start.is_none_or(|start| start < *address) && !entry.allowed.is_empty()
    });
    let page = eligible.by_ref().take(request.limit).collect::<Vec<_>>();
    if page.iter().any(|(address, entry)| {
        !wallet_address(&entry.summary.address).is_ok_and(|approved| approved == *address)
    }) {
        return Err(ReaderError::TemporarilyUnavailable);
    }
    let next_cursor = if eligible.next().is_some() {
        let (address, _) = page.last().ok_or(ReaderError::TemporarilyUnavailable)?;
        Some(paging.issue(context, PagePosition::Contract { address: *address })?)
    } else {
        None
    };
    Ok(VisibleResult::Contracts {
        items: page.into_iter().map(|(_, entry)| entry.summary).collect(),
        next_cursor,
    })
}
