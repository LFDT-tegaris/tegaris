//! Intersect admitted policy with a fresh signed allocation for the exact
//! binding and signature. Historical PTV and receipt custody remain separate.
use crate::ActiveCapsuleLease;
use pc_policy_core::{
    invocation::{InvocationPolicy, ValidatedInvocationPolicy},
    visibility_policy::{AdmittedVisibilityResource, VisibilitySelector},
};
use pc_runtime_types::{
    RuntimeError, RuntimeResult,
    allocation::{AllocationBinding, AllocationResourceKind},
};

pub(crate) fn method_allowed(
    active: &ActiveCapsuleLease<'_>,
    policy: &ValidatedInvocationPolicy,
) -> RuntimeResult<bool> {
    fn visit<'a>(
        active: &ActiveCapsuleLease<'_>,
        p: &InvocationPolicy,
        bindings: &mut impl Iterator<Item = Option<&'a str>>,
        depth: usize,
    ) -> RuntimeResult<bool> {
        if depth > 32 {
            return Err(RuntimeError::BudgetExhausted);
        }
        let id = bindings
            .next()
            .flatten()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if !exact_method_allowed(active, p, id)? {
            return Ok(false);
        }
        for nested in &p.nested_policies {
            if !visit(active, nested, bindings, depth + 1)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    let mut bindings = std::iter::once(Some(policy.configured_identity()?.runtime_binding_id()))
        .chain(
            policy
                .nested_runtime_binding_ids()
                .iter()
                .map(Option::as_deref),
        );
    let allowed = visit(active, policy.artifact(), &mut bindings, 0)?;
    if allowed && bindings.next().is_some() {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(allowed)
}
pub(crate) fn method_definition_allowed(
    active: &ActiveCapsuleLease<'_>,
    policy: &ValidatedInvocationPolicy,
) -> RuntimeResult<bool> {
    exact_method_allowed(
        active,
        policy.artifact(),
        policy.configured_identity()?.runtime_binding_id(),
    )
}

fn exact_method_allowed(
    active: &ActiveCapsuleLease<'_>,
    p: &InvocationPolicy,
    id: &str,
) -> RuntimeResult<bool> {
    let address = format!(
        "0x{}",
        p.contract_address
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let binding = AllocationBinding {
        participant: &p.tenant_id,
        privacy: &p.privacy_domain_id,
        chain: &p.chain_id,
        network: &p.network_id,
        genesis: p.genesis_digest.as_str(),
        address: &address,
        code: p.code_digest.as_str(),
        abi: p.abi_digest.as_str(),
    };
    let key =
        binding.key_for_binding(id, AllocationResourceKind::Method, &p.canonical_signature)?;
    Ok(active.allocation_allows(&key))
}

pub(crate) fn event_allowed(
    active: &ActiveCapsuleLease<'_>,
    resource: &AdmittedVisibilityResource,
) -> RuntimeResult<bool> {
    let VisibilitySelector::Event {
        event_signature,
        runtime_binding_id,
        ..
    } = &resource.selector
    else {
        return Ok(true);
    };
    let b = resource
        .contract_binding
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    let binding = AllocationBinding {
        participant: &resource.participant_id,
        privacy: &resource.privacy_domain_id,
        chain: &b.chain_id,
        network: &b.network_id,
        genesis: &b.genesis_digest,
        address: &b.contract_address,
        code: &b.code_digest,
        abi: &b.abi_digest,
    };
    let key = binding.key_for_binding(
        runtime_binding_id,
        AllocationResourceKind::Event,
        event_signature,
    )?;
    Ok(active.allocation_allows(&key))
}
