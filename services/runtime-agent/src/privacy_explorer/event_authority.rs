//! Current role, allocation and module checks shared by the Explorer's
//! historical Event definitions and individual receipt logs.
use super::{
    contract_read::{DefinitionDisclosure, VisibleDefinition},
    historical_events::HistoricalEventPolicy,
    module_features::ExplorerFeature,
    reader_response::ReaderError,
};
use crate::target_state::{ExplorerIdentityLease, wall_clock_ns};
use pc_policy_core::{
    contract_policy::explorer_abi::explorer_abi_event,
    fact_condition::FactCondition,
    semantics::FactReference,
    visibility_policy::{
        AdmittedVisibilityResource, EVENT_READ_PURPOSE, VisibilityDimension, VisibilityMode,
        VisibilityPolicy, VisibilityRequest, VisibilitySelector, VisibilitySubject,
        evaluate_event_admission,
    },
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::cell::Cell;

pub struct ExplorerEventSource<'a> {
    pub resource: &'a AdmittedVisibilityResource,
    pub policies: &'a [VisibilityPolicy],
    pub required_facts: &'a [FactReference],
    pub risk_class: &'a str,
}

pub struct AdmittedExplorerEvent<'a> {
    source: ExplorerEventSource<'a>,
    mode: VisibilityMode,
    principal: String,
    roles: Vec<String>,
    valid_until_ns: u64,
}

impl<'a> AdmittedExplorerEvent<'a> {
    pub fn authorize(
        lease: &ExplorerIdentityLease<'_>,
        source: ExplorerEventSource<'a>,
    ) -> RuntimeResult<Option<Self>> {
        let VisibilitySelector::Event {
            runtime_binding_id, ..
        } = &source.resource.selector
        else {
            return Err(RuntimeError::InvalidAuthorization);
        };
        let now = wall_clock_ns()?;
        let human = lease.human()?;
        if !human.matches_active_explorer_identity(
            human.principal_id(),
            &source.resource.participant_id,
            &source.resource.privacy_domain_id,
        ) {
            return Ok(None);
        }
        let selected = match human.select_explorer_resource_permissions(
            runtime_binding_id,
            source.risk_class,
            now,
        ) {
            Ok(selected) => selected,
            Err(RuntimeError::Denied) => return Ok(None),
            Err(error) => return Err(error),
        };
        let principal = human.principal_id();
        let mut modes = source.policies.iter().filter(|policy| {
            policy.selector == source.resource.selector
                && policy.purpose == EVENT_READ_PURPOSE
                && match &policy.subject {
                    VisibilitySubject::Principal { principal_id } => principal_id == principal,
                    VisibilitySubject::Role { role_id } => selected.roles.contains(role_id),
                    VisibilitySubject::Workload { .. } => false,
                }
        });
        let Some(first) = modes.next() else {
            return Ok(None);
        };
        if !human.explorer_feature_enabled(ExplorerFeature::HistoricalEvents)? {
            return Ok(None);
        }
        let mode = if first.mode == VisibilityMode::Dynamic
            || modes.any(|policy| policy.mode == VisibilityMode::Dynamic)
        {
            if !human.explorer_feature_enabled(ExplorerFeature::DynamicEvents)? {
                return Err(RuntimeError::RuntimeUnavailable);
            }
            VisibilityMode::Dynamic
        } else {
            VisibilityMode::Static
        };
        let active = lease.active();
        if active.denies_any_scope([runtime_binding_id.as_str()]) {
            return Ok(None);
        }
        active.require_allocation_current(now)?;
        if !crate::allocation::event_allowed(active, source.resource)? {
            return Ok(None);
        }
        Ok(Some(Self {
            source,
            mode,
            principal: principal.to_owned(),
            roles: selected.roles.into_iter().collect(),
            valid_until_ns: selected.valid_until_ns.min(active.expires_at_ns()),
        }))
    }

    pub fn valid_until_ns(&self) -> u64 {
        self.valid_until_ns
    }

    pub fn historical_policy(&self) -> HistoricalEventPolicy<'_> {
        HistoricalEventPolicy {
            resource: self.source.resource,
            current_policies: self.source.policies,
            required_facts: self.source.required_facts,
            mode: self.mode,
            principal_id: &self.principal,
            active_roles: &self.roles,
        }
    }

    pub fn definition(
        &self,
        disclosure: DefinitionDisclosure,
        condition: impl Fn(&FactCondition) -> RuntimeResult<bool>,
    ) -> Result<Option<VisibleDefinition>, ReaderError> {
        use ReaderError::TemporarilyUnavailable;
        if disclosure == DefinitionDisclosure::Denied {
            return Ok(None);
        }
        let missing_input = Cell::new(false);
        let grant = evaluate_event_admission(
            self.source.policies,
            self.source.required_facts,
            &VisibilityRequest {
                selector: &self.source.resource.selector,
                mode: self.mode,
                subject: &VisibilitySubject::Principal {
                    principal_id: self.principal.clone(),
                },
                roles: &self.roles,
                purpose: EVENT_READ_PURPOSE,
            },
            |fact| match condition(fact) {
                Ok(allowed) => allowed,
                Err(_) => {
                    missing_input.set(true);
                    false
                }
            },
        );
        if missing_input.get() {
            return Err(TemporarilyUnavailable);
        }
        let decision = match grant {
            Ok(allowed) => allowed,
            Err(RuntimeError::Denied) => return Ok(None),
            Err(_) => return Err(TemporarilyUnavailable),
        };
        if !decision
            .dimensions
            .contains(&VisibilityDimension::Existence)
            || !decision.dimensions.contains(&VisibilityDimension::Metadata)
        {
            return Ok(None);
        }
        let VisibilitySelector::Event {
            event_signature, ..
        } = &self.source.resource.selector
        else {
            return Err(TemporarilyUnavailable);
        };
        let binding = self
            .source
            .resource
            .contract_binding
            .as_ref()
            .ok_or(TemporarilyUnavailable)?;
        let abi = explorer_abi_event(&binding.canonical_abi, event_signature)
            .map_err(|_| TemporarilyUnavailable)?;
        let disclosure = if disclosure == DefinitionDisclosure::ViewAndExport
            && decision.dimensions.contains(&VisibilityDimension::Export)
        {
            DefinitionDisclosure::ViewAndExport
        } else {
            DefinitionDisclosure::View
        };
        VisibleDefinition::from_allowed_event(abi, disclosure, self.valid_until_ns)
    }
}
