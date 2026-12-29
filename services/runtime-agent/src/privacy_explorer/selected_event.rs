//! Match an owner-verified historical version to the current installed rules.
use super::{
    event_authority::{AdmittedExplorerEvent, ExplorerEventSource},
    event_bindings::ExplorerEventBindings,
    historical_events::{VisibleHistoricalEvent, log_projection},
    module_features::ExplorerFeature,
    transaction_access::CanonicalTransaction,
};
use crate::target_state::{ExplorerIdentityLease, ExplorerInstalledPolicies};
use pc_policy_core::semantics::FactReference;
use pc_policy_core::{
    event_stream::record::EventLog,
    visibility_policy::{AdmittedVisibilityResource, EVENT_READ_PURPOSE, VisibilitySelector},
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::cell::{Cell, RefCell};

const MAXIMUM_PAGE_FACT_CHECKS: usize = 16;

#[derive(Default)]
pub(super) struct EventFactChecks {
    pub(super) used: RefCell<Vec<FactReference>>,
    evaluations: Cell<usize>,
}

impl ExplorerInstalledPolicies {
    pub(super) fn has_historical_event_policy(&self, resource: &AdmittedVisibilityResource) -> bool {
        self.visibility.iter().any(|policy| {
            policy.selector == resource.selector && policy.purpose == EVENT_READ_PURPOSE
        })
    }
}

pub(super) fn project_event(
    lease: &ExplorerIdentityLease<'_>,
    policies: &ExplorerInstalledPolicies,
    bindings: &ExplorerEventBindings,
    transaction: &CanonicalTransaction<'_>,
    log: &EventLog,
    expiry: &Cell<u64>,
    fact_checks: &EventFactChecks,
) -> RuntimeResult<Option<VisibleHistoricalEvent>> {
    if !lease
        .human()?
        .explorer_feature_enabled(ExplorerFeature::HistoricalEvents)?
    {
        return Ok(None);
    }
    let mut scoped = policies
        .visibility_resources
        .iter()
        .filter(|resource| {
            matches!(resource.selector, VisibilitySelector::Event { .. })
                && policies.has_historical_event_policy(resource)
                && resource.participant_id == transaction.participant_id
                && resource.privacy_domain_id == transaction.privacy_domain_id
                && resource.contract_binding.as_ref().is_some_and(|binding| {
                    binding.contract_address == log.address
                        && super::event_bindings::binding_matches_chain(
                            binding,
                            transaction.chain_id,
                            transaction.network_id,
                            transaction.genesis_hash,
                        )
                })
        })
        .peekable();
    if scoped.peek().is_none() {
        return Ok(None);
    }
    let Some(resource) = bindings.historical_event(scoped, transaction, log)? else {
        return Ok(None);
    };
    let routing = lease.installed_explorer_routing()?;
    let route = routing.select_event_read(resource, 0)?;
    let valid_until = route.valid_until_ns();
    if crate::target_state::wall_clock_ns()? >= valid_until {
        return Err(RuntimeError::ExpiredAuthorization);
    }
    let Some(event) = AdmittedExplorerEvent::authorize(
        lease,
        ExplorerEventSource {
            resource,
            policies: &policies.visibility,
            required_facts: &policies.required_facts,
            risk_class: &route.assignment.risk_class,
        },
    )?
    else {
        return Ok(None);
    };
    let result = log_projection(
        transaction,
        log,
        event.historical_policy(),
        |condition, log| {
            let next = fact_checks.evaluations.get() + 1;
            if next > MAXIMUM_PAGE_FACT_CHECKS {
                return Err(RuntimeError::BudgetExhausted);
            }
            fact_checks.evaluations.set(next);
            let decision = lease.explorer_external_event_condition(condition, log)?;
            let mut used = fact_checks.used.borrow_mut();
            if !used.contains(condition.fact()) {
                used.push(condition.fact().clone());
            }
            expiry.set(expiry.get().min(decision.valid_until_ns));
            Ok(decision.allowed)
        },
    )?;
    if result.is_some() {
        expiry.set(expiry.get().min(event.valid_until_ns()).min(valid_until));
    }
    Ok(result)
}
