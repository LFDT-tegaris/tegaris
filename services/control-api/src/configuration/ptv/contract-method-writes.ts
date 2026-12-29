import type { PoolClient } from 'pg';
export function insertContractMethodPolicy(
  client: PoolClient,
  parameters: [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    readonly string[],
    string,
    string,
    readonly string[],
    string | null,
    string,
    string,
    string | null,
    string | null,
    string | null,
    string | null,
  ],
) {
  return client.query(
    `insert into control.contract_method_policy
          (contract_method_policy_id,participant_id,privacy_domain_id,runtime_binding_id,abi_artifact_id,
           canonical_signature,selector,effect,required_roles,approval_requirement,mfa_requirement,
           environments,argument_rule_version_id,rpc_method_policy_digest,nested_call_set_digest,
           policy_generation_digest,state,ptv_receiver_rule,ptv_recipient_policy,ptv_fact_admission_profile)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'ACTIVE',$17::jsonb,$18::jsonb,$19::jsonb)`,
    parameters,
  );
}
