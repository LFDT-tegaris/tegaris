//! Use the selected target's actor-scoped invocation and Event authorities
//! to construct contract displays. Raw ABI data never leaves this path.
use super::{
    chain_read::unavailable,
    contract_read::{
        ContractDefinitions, DefinitionDisclosure, VisibleDefinition,
        method_access_until, method_definition, visible_contract_page,
    },
    disclosure::{ExplorerDisclosureProfile, projection_until, permits_export, Projection, current_disclosure},
    event_authority::{AdmittedExplorerEvent, ExplorerEventSource},
    module_features::ExplorerFeature,
    paging::PageContext,
    read_request::ExplorerReadRequest,
    reader_http::{ExplorerRequestAuthority, NANOS_PER_MILLISECOND},
    reader_owner::{SummaryProfile, TegarisExplorerReader},
    reader_response::{ContractSummary, ReaderDecision, ReaderError},
    release::{ContractPurpose, ReleaseSubject},
};
use crate::target_state::{ExplorerIdentityLease, ExplorerInstalledPolicies, wall_clock_ns};
use pc_policy_core::{visibility_policy::VisibilitySelector, wallet_rpc::wallet_address};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const CONTRACT_LIST: &[u8] = b"contracts:read";

#[derive(Clone)]
pub struct ContractProfiles {
    pub export: Option<SummaryProfile>,
}

fn select_definition_disclosure(
    reader: &TegarisExplorerReader,
    active: &ExplorerIdentityLease<'_>,
    installed: &ExplorerInstalledPolicies,
    purpose: ContractPurpose,
) -> Result<(DefinitionDisclosure, u64), ReaderError> {
    let evaluate = |profile: &SummaryProfile| {
        current_disclosure(
            active,
            ExplorerDisclosureProfile {
                selector: &profile.selector,
                purpose: &profile.purpose,
                mode: profile.mode,
                risk_class: &profile.risk_class,
            },
            &installed.visibility,
            &installed.required_facts,
            super::disclosure::unsupported_definition_condition,
        )
        .map_err(unavailable)
    };
    let Some(expiry) = projection_until(active, installed, Projection::Definitions)
        .map_err(unavailable)? else {
        return Ok((DefinitionDisclosure::Denied, active.active().expires_at_ns()));
    };
    if purpose == ContractPurpose::AbiDownload {
        if let Some(profile) = &reader.contract_profiles.export {
            if let Some(export) = evaluate(profile)? {
                if permits_export(&export.decision) {
                    return Ok((DefinitionDisclosure::ViewAndExport, expiry.min(export.valid_until_ns)));
                }
            }
        }
    }
    Ok((DefinitionDisclosure::View, expiry))
}

pub(super) async fn read_contracts(
    reader: &TegarisExplorerReader,
    authority: ExplorerRequestAuthority<'_>,
    request: ExplorerReadRequest,
) -> Result<ReaderDecision, ReaderError> {
    let (subject, address, purpose) = match &request {
        ExplorerReadRequest::Contracts(_) => {
            (ReleaseSubject::Contracts, None, ContractPurpose::View)
        }
        ExplorerReadRequest::Contract(request) => (
            ReleaseSubject::Contract {
                address: request.address.clone(),
                purpose: request.purpose,
            },
            Some(wallet_address(&request.address).map_err(unavailable)?),
            request.purpose,
        ),
        _ => return Err(ReaderError::InvalidRequest),
    };
    let registered = authority.registration();
    let chain_id = registered.chain_id.to_string();
    let viewer = authority.viewer();
    let participant = viewer.participant_id.to_string();
    let privacy = viewer.privacy_domain_id.to_string();
    let (installed, initial, disclosure, discovery_expiry, allowed_methods) = {
        let active = authority.acquire()?;
        let (initial, _) = reader.versions(&active, &subject)?;
        let mut installed = active.installed_policies().map_err(unavailable)?;
        let (disclosure, expiry) =
            select_definition_disclosure(reader, &active, &installed, purpose)?;
        installed.methods.retain(|policy| {
            let method = policy.artifact();
            method.active
                && !method.rpc_denied
                && method.tenant_id == participant
                && method.privacy_domain_id == privacy
                && method.chain_id == chain_id
                && method.network_id == reader.network_id
                && method.genesis_digest == registered.genesis_digest
                && address.is_none_or(|address| policy.exposed_contract_address() == address)
        });
        if disclosure == DefinitionDisclosure::Denied
            || (!installed.methods.is_empty()
                && !active
                    .human()
                    .map_err(unavailable)?
                    .explorer_feature_enabled(ExplorerFeature::ContractMethods)
                    .map_err(unavailable)?)
        {
            installed.methods.clear();
        }
        let mut allowed = Vec::new();
        if !installed.methods.is_empty() {
            let routing = active.installed_explorer_routing().map_err(unavailable)?;
            let human = active.human().map_err(unavailable)?;
            let now = wall_clock_ns().map_err(unavailable)?;
            for policy in installed.methods.drain(..) {
                let route = routing.explorer_method_route(&policy).map_err(unavailable)?;
                if let Some(until) = method_access_until(
                    active.active(),
                    human,
                    &policy,
                    &route.assignment.risk_class,
                    now,
                )? {
                    let deadline = until.min(route.valid_until_ns());
                    if now >= deadline {
                        return Err(ReaderError::TemporarilyUnavailable);
                    }
                    allowed.push((policy, deadline));
                }
            }
        }
        (installed, initial, disclosure, expiry, allowed)
    };
    let mut approved_abi = BTreeMap::new();
    for (policy, until) in &allowed_methods {
        let identity = policy.configured_identity().map_err(unavailable)?;
        let key = (
            identity.runtime_binding_id(),
            identity.runtime_binding_revision().map_err(unavailable)?,
        );
        if let std::collections::btree_map::Entry::Vacant(entry) = approved_abi.entry(key) {
            let (current, _) = reader.versions(&authority.acquire()?, &subject)?;
            if current != initial || wall_clock_ns().map_err(unavailable)? >= *until {
                return Err(if subject.is_page() {
                    ReaderError::RestartPage
                } else {
                    ReaderError::TemporarilyUnavailable
                });
            }
            entry.insert(reader.contract_abi.method_abi(policy).await?);
        }
    }

    let active = authority.acquire()?;
    let (versions, mut expiry) = reader.versions(&active, &subject)?;
    if versions != initial {
        return Err(if subject.is_page() {
            ReaderError::RestartPage
        } else {
            ReaderError::TemporarilyUnavailable
        });
    }
    expiry = expiry.min(discovery_expiry);
    let mut entries = BTreeMap::new();
    let mut definition_keys = BTreeSet::new();
    if disclosure != DefinitionDisclosure::Denied {
        let human = active.human().map_err(unavailable)?;
        let now_ns = wall_clock_ns().map_err(unavailable)?;
        let routing = active.installed_explorer_routing().map_err(unavailable)?;
        for (policy, until) in &allowed_methods {
            let id = policy.configured_identity().map_err(unavailable)?;
            let revision = id.runtime_binding_revision().map_err(unavailable)?;
            let address = policy.exposed_contract_address();
            if now_ns >= *until {
                return Err(ReaderError::TemporarilyUnavailable);
            }
            let definition = method_definition(
                policy,
                approved_abi
                    .get(&(id.runtime_binding_id(), revision))
                    .ok_or(ReaderError::TemporarilyUnavailable)?,
                disclosure,
                *until,
            )?;
            if let Some(value) = definition {
                if !definition_keys.insert((
                    address,
                    DefinitionKind::Method,
                    policy.artifact().canonical_signature.as_str(),
                )) {
                    return Err(ReaderError::TemporarilyUnavailable);
                }
                append_definition(&mut entries, address, value, &mut expiry);
            }
        }
        for resource in &installed.visibility_resources {
            let VisibilitySelector::Event {
                event_signature, ..
            } = &resource.selector
            else {
                continue;
            };
            if resource.participant_id != participant
                || resource.privacy_domain_id != privacy
                || !installed.has_historical_event_policy(resource)
            {
                continue;
            }
            let binding = resource
                .contract_binding
                .as_ref()
                .ok_or(ReaderError::TemporarilyUnavailable)?;
            if !super::event_bindings::binding_matches_chain(
                binding,
                &chain_id,
                &reader.network_id,
                &reader.genesis_hash,
            ) {
                continue;
            }
            let event_address = wallet_address(&binding.contract_address).map_err(unavailable)?;
            if address.is_some_and(|address| address != event_address) {
                continue;
            }
            if !human
                .explorer_feature_enabled(ExplorerFeature::HistoricalEvents)
                .map_err(unavailable)?
            {
                continue;
            }
            let route = routing
                .select_event_read(resource, 0)
                .map_err(unavailable)?;
            if now_ns >= route.valid_until_ns() {
                return Err(ReaderError::TemporarilyUnavailable);
            }
            let Some(admission) = AdmittedExplorerEvent::authorize(
                &active,
                ExplorerEventSource {
                    resource,
                    risk_class: &route.assignment.risk_class,
                    policies: &installed.visibility,
                    required_facts: &installed.required_facts,
                },
            )
            .map_err(unavailable)?
            else {
                continue;
            };
            let definition = admission.definition(
                disclosure,
                super::disclosure::unsupported_definition_condition,
            )?;
            if let Some(value) = definition {
                if !definition_keys.insert((
                    event_address,
                    DefinitionKind::Event,
                    event_signature.as_str(),
                )) {
                    return Err(ReaderError::TemporarilyUnavailable);
                }
                expiry = expiry.min(route.valid_until_ns());
                append_definition(&mut entries, event_address, value, &mut expiry);
            }
        }
    }

    let result = match request {
        ExplorerReadRequest::Contracts(page) => visible_contract_page(
            entries,
            &page,
            &reader.paging,
            &PageContext {
                viewer,
                target_id: registered.target_id,
                query_digest: Sha256::digest(CONTRACT_LIST).into(),
                versions,
            },
        ),
        ExplorerReadRequest::Contract(_) => {
            let address = address.ok_or(ReaderError::InvalidRequest)?;
            entries
                .remove(&address)
                .ok_or(ReaderError::NotFound)?
                .exact(address, purpose)
        }
        _ => Err(ReaderError::InvalidRequest),
    }?;
    Ok(ReaderDecision::Visible {
        result,
        versions,
        event_facts: Vec::new(),
        valid_until_ms: expiry / NANOS_PER_MILLISECOND,
    })
}

#[derive(Eq, Ord, PartialOrd, PartialEq)]
enum DefinitionKind {
    Method,
    Event,
}

fn append_definition(
    contracts: &mut BTreeMap<[u8; 20], ContractDefinitions>,
    address: [u8; 20],
    definition: VisibleDefinition,
    expiry: &mut u64,
) {
    *expiry = (*expiry).min(definition.valid_until_ns);
    contracts
        .entry(address)
        .or_insert_with(|| ContractDefinitions {
            summary: ContractSummary {
                address: format!(
                    "0x{}",
                    address
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                ),
                name: None,
            },
            allowed: Vec::new(),
        })
        .allowed
        .push(definition);
}
