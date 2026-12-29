//! Pure deployment/RPC eligibility, shared by advisory preparation and native
//! enforcement. An Eligible result is never an invocation authorization.
use super::AdmittedDeploymentPolicy;
use crate::rpc_policy::{RpcEffect, RpcSurfacePolicy};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeploymentEligibility {
    Eligible,
    /// Only a matching explicit RPC deny prevented otherwise eligible use.
    ExplicitRpcDeny,
    Ineligible,
}

pub fn deployment_eligibility(
    publication: &AdmittedDeploymentPolicy,
    rpc_policies: &[RpcSurfacePolicy],
    roles: &[String],
) -> DeploymentEligibility {
    let definition = &publication.definition;
    if definition.approval_requirement != "NONE"
        || definition.webauthn_required
        || definition
            .required_roles
            .iter()
            .any(|role| !roles.contains(role))
    {
        return DeploymentEligibility::Ineligible;
    }
    let mut matched = false;
    let mut denied = false;
    for policy in rpc_policies {
        if policy.participant_id != publication.participant_id
            || policy.privacy_domain_id != publication.privacy_domain_id
        {
            return DeploymentEligibility::Ineligible;
        }
        for rule in policy
            .rules
            .iter()
            .filter(|rule| rule.method == "eth_sendRawTransaction")
        {
            matched = true;
            if rule.required_roles.iter().any(|role| !roles.contains(role)) {
                return DeploymentEligibility::Ineligible;
            }
            denied |= rule.effect == RpcEffect::Deny;
        }
    }
    if !matched {
        DeploymentEligibility::Ineligible
    } else if denied {
        DeploymentEligibility::ExplicitRpcDeny
    } else {
        DeploymentEligibility::Eligible
    }
}
