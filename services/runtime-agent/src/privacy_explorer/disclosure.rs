//! Resolve an explicitly approved incoming-reader disclosure selector. The
//! outbound projection profile only applies when the deployment binds an
//! exact compatible purpose, field set and resource for this reader.
use crate::target_state::{ExplorerIdentityLease, ExplorerInstalledPolicies, wall_clock_ns};
use pc_policy_core::{
    fact_condition::FactCondition,
    semantics::FactReference,
    visibility_policy::{
        VisibilityDecision, VisibilityDimension, VisibilityMode, VisibilityPolicy,
        VisibilityRequest, VisibilitySelector, VisibilitySubject, evaluate_visibility,
    },
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::cell::Cell;

pub struct ExplorerDisclosureProfile<'a> {
    pub selector: &'a VisibilitySelector,
    pub purpose: &'a str,
    pub mode: VisibilityMode,
    pub risk_class: &'a str,
}

pub struct CurrentDisclosure {
    pub decision: VisibilityDecision,
    pub valid_until_ns: u64,
}

// A definition or summary has no historical Fact occurrence to bind.
// Dynamic external Event conditions are evaluated on the actual receipt log.
pub(super) fn unsupported_definition_condition(_: &FactCondition) -> RuntimeResult<bool> {
    Err(RuntimeError::ResponseWithheld)
}

pub fn current_disclosure(
    lease: &ExplorerIdentityLease<'_>,
    profile: ExplorerDisclosureProfile<'_>,
    policies: &[VisibilityPolicy],
    facts: &[FactReference],
    fact_allows: impl Fn(&FactCondition) -> RuntimeResult<bool>,
) -> RuntimeResult<Option<CurrentDisclosure>> {
    let VisibilitySelector::Disclosure { profile_id, .. } = profile.selector else {
        return Err(RuntimeError::InvalidAuthorization);
    };
    let human = lease.human()?;
    let authority = match human.select_explorer_resource_permissions(
        profile_id,
        profile.risk_class,
        wall_clock_ns()?,
    ) {
        Ok(authority) => authority,
        Err(RuntimeError::Denied) => return Ok(None),
        Err(error) => return Err(error),
    };
    if lease.active().denies_any_scope([profile_id.as_str()]) {
        return Ok(None);
    }
    let missing_fact = Cell::new(false);
    let roles = authority.roles.into_iter().collect::<Vec<_>>();
    let result = evaluate_visibility(
        policies,
        facts,
        &VisibilityRequest {
            selector: profile.selector,
            mode: profile.mode,
            subject: &VisibilitySubject::Principal {
                principal_id: human.principal_id().to_owned(),
            },
            purpose: profile.purpose,
            roles: &roles,
        },
        |fact| match fact_allows(fact) {
            Ok(allowed) => allowed,
            Err(_) => {
                missing_fact.set(true);
                false
            }
        },
    );
    if missing_fact.get() {
        return Err(RuntimeError::RuntimeUnavailable);
    }
    match result {
        Ok(decision) => Ok(Some(CurrentDisclosure {
            decision,
            valid_until_ns: authority.valid_until_ns.min(lease.active().expires_at_ns()),
        })),
        Err(RuntimeError::Denied) => Ok(None),
        Err(error) => Err(error),
    }
}

// A reviewed reader can display only these fixed fields. Preserve any
// narrower principal policies already installed for the legacy purposes.
pub(super) enum Projection {
    Summary,
    Definitions,
}

const SUMMARY_FIELDS: &[&str] = &["PEF-TX-BLOCK-NUMBER", "PEF-TX-HASH"];
const DEFINITION_FIELDS: &[&str] = &["PEF-CONTRACT-ADDRESS", "PEF-CONTRACT-PERMITTED-ABI"];
pub const EXPORT_PURPOSE: &str = "contract_export";

fn includes(decision: &VisibilityDecision, fields: &[&str]) -> bool {
    decision.dimensions.contains(&VisibilityDimension::Existence)
        && decision.dimensions.contains(&VisibilityDimension::Metadata)
        && fields.iter().all(|field| decision.fields.contains(*field))
}

pub(super) fn projection_until(
    lease: &ExplorerIdentityLease<'_>,
    installed: &ExplorerInstalledPolicies,
    projection: Projection,
) -> RuntimeResult<Option<u64>> {
    let (purpose, risk_class, fields) = match projection {
        Projection::Summary => ("transaction_summary", "STANDARD", SUMMARY_FIELDS),
        Projection::Definitions => ("contract_view", "LOW", DEFINITION_FIELDS),
    };
    let principal = lease.human()?.principal_id();
    let mut until = lease.active().expires_at_ns();
    for rule in &installed.visibility {
        if !matches!(&rule.selector, VisibilitySelector::Disclosure { .. })
            || rule.purpose != purpose
            || !matches!(&rule.subject, VisibilitySubject::Principal {principal_id} if principal_id == principal)
        {
            continue;
        }
        let Some(current) = current_disclosure(
            lease,
            ExplorerDisclosureProfile {selector: &rule.selector, purpose, mode: rule.mode, risk_class},
            &installed.visibility,
            &installed.required_facts,
            unsupported_definition_condition,
        )? else { return Ok(None) };
        if !includes(&current.decision, fields) {
            return Ok(None);
        }
        until = until.min(current.valid_until_ns);
    }
    Ok(Some(until))
}

pub(super) fn permits_export(decision: &VisibilityDecision) -> bool {
    includes(decision, DEFINITION_FIELDS) && decision.dimensions.contains(&VisibilityDimension::Export)
}
