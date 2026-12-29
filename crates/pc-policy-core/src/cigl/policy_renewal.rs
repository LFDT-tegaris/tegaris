//! Non-authorizing comparison shared by proposal inspection and Fleet's final
//! composition fence. A compatible result is never an activation or a grant.
use crate::contract_policy::{
    AdmittedContractPolicy, compile_admitted_contract_policies,
    compile_admitted_contract_policies_for_scope,
};
use crate::invocation::{
    ValidatedInvocationPolicy, active_invocation_participant_scope, active_invocation_workload,
};
use crate::semantics::PolicySemanticDocument;
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult, canonical_bytes};
use serde::Deserialize;
use std::collections::BTreeSet;

/// Preserve the historical Fleet comparison and its canonical bytes exactly.
/// Only enclosing graph/artifact identity and, for an approved renewal, the
/// enclosing generation are excluded. All actual authorization remains bound.
pub fn comparable_policy_digest(
    policy: &ValidatedInvocationPolicy,
    renewal: bool,
) -> RuntimeResult<Digest> {
    let mut artifact = policy.artifact().clone();
    artifact.nested_call_set_digest = None;
    fn clear_encoded_identity(artifact: &mut crate::invocation::InvocationPolicy, renewal: bool) {
        artifact.policy_artifact_digest = Digest::of([]);
        if renewal {
            artifact.policy_generation_digest = Digest::of([]);
        }
        for nested in &mut artifact.nested_policies {
            clear_encoded_identity(nested, renewal);
        }
    }
    clear_encoded_identity(&mut artifact, renewal);
    Ok(Digest::of(canonical_bytes(&artifact)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRenewalComparison {
    pub configuration_cbor: Vec<u8>,
    pub configuration_digest: Digest,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub previous_semantic_cbor: Vec<u8>,
    pub previous_semantic_digest: Digest,
    pub semantic_cbor: Vec<u8>,
    pub semantic_digest: Digest,
    pub previous_contracts: Vec<AdmittedContractPolicy>,
    pub contracts: Vec<AdmittedContractPolicy>,
    pub selected_method_ids: Vec<String>,
}

impl PolicyRenewalComparison {
    pub fn incompatible_methods(&self) -> RuntimeResult<Vec<String>> {
        if self.selected_method_ids.is_empty()
            || self.selected_method_ids.len() > 2048
            || self.previous_semantic_cbor.len() > 4 * 1024 * 1024
            || self.semantic_cbor.len() > 4 * 1024 * 1024
            || self.previous_contracts.len() > 2048
            || self.contracts.len() > 2048
            || self.configuration_cbor.len() > 4 * 1024 * 1024
            || self
                .selected_method_ids
                .windows(2)
                .any(|ids| ids[0] >= ids[1])
        {
            return Err(RuntimeError::InvalidInput);
        }
        let previous = PolicySemanticDocument::decode(&self.previous_semantic_cbor)
            .map_err(|_| RuntimeError::InvalidInput)?;
        let next = PolicySemanticDocument::decode(&self.semantic_cbor)
            .map_err(|_| RuntimeError::InvalidInput)?;
        if previous.digest().map_err(|_| RuntimeError::InvalidInput)?
            != self.previous_semantic_digest
            || next.digest().map_err(|_| RuntimeError::InvalidInput)? != self.semantic_digest
            || [&previous, &next].iter().any(|document| {
                document.participant_id != self.participant_id
                    || document.privacy_domain_id != self.privacy_domain_id
            })
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let actor_scope = active_invocation_participant_scope(
            &self.configuration_cbor,
            &self.configuration_digest,
            &self.participant_id,
            &self.privacy_domain_id,
        )?;
        let workload = if actor_scope.is_some() {
            String::new()
        } else {
            active_invocation_workload(
                &self.configuration_cbor,
                &self.configuration_digest,
                &self.participant_id,
                &self.privacy_domain_id,
            )?
        };
        let previous_contracts =
            crate::contract_simulation::execution_methods(&previous, &self.previous_contracts)
                .map_err(|_| RuntimeError::InvalidAuthorization)?;
        let next_contracts = crate::contract_simulation::execution_methods(&next, &self.contracts)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        for (document, contracts) in [
            (&previous, previous_contracts.as_ref()),
            (&next, next_contracts.as_ref()),
        ] {
            let ids: BTreeSet<_> = contracts
                .iter()
                .map(|contract| &contract.asset_id)
                .collect();
            if ids.len() != contracts.len()
                || contracts.len() != document.contract_policies.len()
                || contracts.iter().any(|contract| {
                    contract.tenant_id != self.participant_id
                        || contract.privacy_domain_id != self.privacy_domain_id
                        || !document.contract_policies.iter().any(|reference| {
                            reference.contract_method_policy_id == contract.asset_id
                                && reference.revision == contract.policy_version
                        })
                })
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
        let compile = |document: &PolicySemanticDocument,
                       contracts: &[AdmittedContractPolicy],
                       generation: &Digest| {
            match &actor_scope {
                Some(scope) => compile_admitted_contract_policies_for_scope(
                    contracts,
                    &document.rpc_policies,
                    generation,
                    "",
                    &[],
                    Some(scope),
                ),
                None => compile_admitted_contract_policies(
                    contracts,
                    &document.rpc_policies,
                    generation,
                    &workload,
                ),
            }
            .map_err(|_| RuntimeError::InvalidAuthorization)
        };
        let before = compile(
            &previous,
            &previous_contracts,
            &self.previous_semantic_digest,
        )?;
        let after = compile(&next, &next_contracts, &self.semantic_digest)?;
        let find = |policies: &[ValidatedInvocationPolicy], id: &str| {
            let mut matches = policies.iter().filter(|policy| {
                policy
                    .configured_identity()
                    .is_ok_and(|identity| identity.contract_method_policy_id() == id)
            });
            let first = matches.next().ok_or(RuntimeError::GenerationMismatch)?;
            if matches.next().is_some() {
                return Err(RuntimeError::GenerationMismatch);
            }
            comparable_policy_digest(first, true)
        };
        let mut incompatible = Vec::new();
        for id in &self.selected_method_ids {
            match (
                find(before.as_ref().map_or(&[], |bundle| &bundle.policies), id),
                find(after.as_ref().map_or(&[], |bundle| &bundle.policies), id),
            ) {
                (Ok(left), Ok(right)) if left == right => {}
                _ => incompatible.push(id.clone()),
            }
        }
        Ok(incompatible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract_policy::tests::{admitted, rpc_policy};
    use crate::rpc_policy::{RpcEffect, RpcRule};
    use crate::semantics::{ContractPolicyReference, ModuleBinding};

    fn document(contracts: &[AdmittedContractPolicy]) -> PolicySemanticDocument {
        PolicySemanticDocument {
            event_composition: None,
            visibility_policies: Vec::new(),
            fact_conditions: Vec::new(),
            indexer_policies: Vec::new(),
            deployment_policies: Vec::new(),
            schema_version: "1.0.0".into(),
            participant_id: contracts[0].tenant_id.clone(),
            privacy_domain_id: contracts[0].privacy_domain_id.clone(),
            module_bindings: [
                "pc.policy.rpc-surface",
                "pc.policy.contract-method",
                "pc.policy.argument-guard",
            ]
            .map(|module_id| ModuleBinding {
                module_id: module_id.into(),
                semantic_version: "1.0.0".into(),
                manifest_digest: format!("sha256:{}", Digest::of(module_id).as_str()),
                configuration_digest: format!("sha256:{}", Digest::of(module_id).as_str()),
            })
            .to_vec(),
            rpc_policies: vec![rpc_policy()],
            contract_policies: contracts
                .iter()
                .map(|contract| ContractPolicyReference {
                    contract_method_policy_id: contract.asset_id.clone(),
                    revision: contract.policy_version.clone(),
                })
                .collect(),
            required_facts: Vec::new(),
        }
    }

    fn input() -> PolicyRenewalComparison {
        let contract = admitted();
        let document = document(std::slice::from_ref(&contract));
        let bytes = crate::pc_cbor_1(&document);
        let bundle = compile_admitted_contract_policies(
            std::slice::from_ref(&contract),
            &document.rpc_policies,
            &document.digest().unwrap(),
            "workload",
        )
        .unwrap()
        .unwrap();
        PolicyRenewalComparison {
            configuration_cbor: bundle.configuration_cbor,
            configuration_digest: bundle.configuration_digest,
            participant_id: document.participant_id.clone(),
            privacy_domain_id: document.privacy_domain_id.clone(),
            previous_semantic_cbor: bytes.clone(),
            previous_semantic_digest: document.digest().unwrap(),
            semantic_cbor: bytes,
            semantic_digest: document.digest().unwrap(),
            selected_method_ids: vec![contract.asset_id.clone()],
            previous_contracts: vec![contract.clone()],
            contracts: vec![contract],
        }
    }

    fn change_next(
        input: &mut PolicyRenewalComparison,
        change: impl FnOnce(&mut PolicySemanticDocument),
    ) {
        let mut document = PolicySemanticDocument::decode(&input.semantic_cbor).unwrap();
        change(&mut document);
        input.semantic_digest = document.digest().unwrap();
        input.semantic_cbor = crate::pc_cbor_1(&document);
    }

    #[test]
    fn unchanged_authority_remains_compatible_without_granting_serving() {
        assert!(input().incompatible_methods().unwrap().is_empty());
    }

    #[test]
    fn terminal_rpc_deny_is_reported_before_composition() {
        let mut input = input();
        change_next(&mut input, |document| {
            let mut deny = rpc_policy();
            deny.rules[0].effect = RpcEffect::Deny;
            document.rpc_policies.push(deny);
        });
        assert_eq!(
            input.incompatible_methods().unwrap(),
            input.selected_method_ids
        );
    }

    #[test]
    fn additional_rpc_roles_change_effective_authority() {
        let mut input = input();
        change_next(&mut input, |document| {
            let mut extra = rpc_policy();
            extra.rules[0].required_roles = vec!["extra-required-role".into()];
            document.rpc_policies.push(extra);
        });
        assert_eq!(
            input.incompatible_methods().unwrap(),
            input.selected_method_ids
        );
    }

    #[test]
    fn redundant_rpc_role_does_not_invent_an_authority_change() {
        let mut input = input();
        change_next(&mut input, |document| {
            let mut extra = rpc_policy();
            extra.rules[0].required_roles = vec!["treasury-writer".into()];
            document.rpc_policies.push(extra);
        });
        assert!(input.incompatible_methods().unwrap().is_empty());
    }

    #[test]
    fn unrelated_rpc_rule_does_not_require_reanalysis() {
        let mut input = input();
        change_next(&mut input, |document| {
            let mut extra = rpc_policy();
            extra.rules = vec![RpcRule {
                method: "eth_call".into(),
                effect: RpcEffect::Deny,
                required_roles: vec![],
            }];
            document.rpc_policies.push(extra);
        });
        assert!(input.incompatible_methods().unwrap().is_empty());
    }

    #[test]
    fn method_approval_and_roles_remain_part_of_the_comparison() {
        let mut input = input();
        input.contracts[0].approval_requirement = "NONE".into();
        assert_eq!(
            input.incompatible_methods().unwrap(),
            input.selected_method_ids
        );
        input.contracts[0] = admitted();
        input.contracts[0]
            .required_roles
            .push("another-role".into());
        assert_eq!(
            input.incompatible_methods().unwrap(),
            input.selected_method_ids
        );
    }

    #[test]
    fn mismatched_digest_scope_context_and_duplicate_selection_are_rejected() {
        let mut value = input();
        value.semantic_digest = Digest::of("foreign");
        assert!(value.incompatible_methods().is_err());
        let mut value = input();
        value.privacy_domain_id = "foreign".into();
        assert!(value.incompatible_methods().is_err());
        let mut value = input();
        value.configuration_digest = Digest::of("replaced");
        assert!(value.incompatible_methods().is_err());
        let mut value = input();
        value
            .selected_method_ids
            .push(value.selected_method_ids[0].clone());
        assert!(value.incompatible_methods().is_err());
    }

    #[test]
    fn removed_selected_method_is_incompatible_and_source_substitution_is_rejected() {
        let mut value = input();
        let mut replacement = admitted();
        replacement.asset_id = "018f0000-0000-7000-8000-000000000703".into();
        change_next(&mut value, |document| {
            document.contract_policies[0].contract_method_policy_id = replacement.asset_id.clone();
        });
        value.contracts = vec![replacement];
        assert_eq!(
            value.incompatible_methods().unwrap(),
            value.selected_method_ids
        );
        let mut value = input();
        value.contracts[0].policy_version = "2".into();
        assert!(value.incompatible_methods().is_err());
    }
}
