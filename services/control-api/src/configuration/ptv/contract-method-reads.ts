import type { PoolClient } from 'pg';
import type { ContractMethodPolicyRecord } from './contract-method-types.js';
export const contractMethodProjection = `contract_method_policy_id as "contractMethodPolicyId",
                runtime_binding_id as "runtimeBindingId",abi_artifact_id as "abiArtifactId",
                canonical_signature as "canonicalSignature",selector,effect,
                required_roles as "requiredRoles",approval_requirement as "approvalRequirement",
                mfa_requirement as "mfaRequirement",environments,
                argument_rule_version_id as "argumentRuleVersionId",
                rpc_method_policy_digest as "rpcMethodPolicyDigest",
                nested_call_set_digest as "nestedCallSetDigest",ptv_recipient_policy as "ptvRecipientPolicy",
                ptv_fact_admission_profile as "ptvFactAdmissionProfile",state,
                policy_generation_digest as "policyGenerationDigest",revision::text,
                created_at::text as "createdAt"`;

export function readContractMethodPolicy(client: PoolClient, parameters: [string]) {
  return client.query<ContractMethodPolicyRecord>(
    `select ${contractMethodProjection}
           from control.contract_method_policy where contract_method_policy_id=$1`,
    parameters,
  );
}

export function readMethodArgumentVersion(
  client: PoolClient,
  parameters: [string, string, string, string],
) {
  return client.query(
    `select 1 from control.typed_argument_rule_version
            where argument_rule_version_id=$1 and runtime_binding_id=$2 and abi_artifact_id=$3
              and canonical_signature=$4 and state='ACTIVE'`,
    parameters,
  );
}

export function readMethodSelectorCollision(
  client: PoolClient,
  parameters: [string, string, string],
) {
  return client.query(
    `select 1 from control.contract_method_policy
          where runtime_binding_id=$1 and selector=$2 and canonical_signature<>$3
            and state in ('PREPARED','ACTIVE')`,
    parameters,
  );
}

export function lockContractMethodAbi(client: PoolClient, parameters: [string, string, string]) {
  return client.query<{
    readonly canonicalAbi: readonly unknown[];
    readonly bindingRevision: string;
    readonly chainId: string;
    readonly networkId: string;
    readonly genesisDigest: string;
  }>(
    `select artifact.canonical_abi as "canonicalAbi",binding.revision::text as "bindingRevision",binding.chain_id as "chainId",
           binding.network_id as "networkId",binding.genesis_digest as "genesisDigest"
           from control.contract_runtime_binding binding
           join control.abi_artifact artifact on artifact.participant_id=binding.participant_id
            and artifact.privacy_domain_id=binding.privacy_domain_id
            and artifact.abi_artifact_id=binding.abi_artifact_id
          where binding.runtime_binding_id=$1 and binding.abi_artifact_id=$2
            and artifact.abi_digest=$3 and binding.state='BOUND' for share of binding,artifact`,
    parameters,
  );
}
