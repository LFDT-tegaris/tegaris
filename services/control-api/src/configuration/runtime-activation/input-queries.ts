/** Shared by policy-release and target activation. These names refer to the
 * existing `target` row; the selected configuration remains data, not authority.
 * Multiple eligible inputs deliberately produce no candidate. */
export const runtimeActivationInputJoins = `
 join lateral (
   select decode(min(encode(input.configuration_digest,'hex')),'hex') configuration_digest,
          jsonb_agg(input.resource_bindings)->0 resource_bindings
   from control.module_installation installation
   join control.module_version version on version.module_version_id=installation.module_version_id
   join control.runtime_configuration_input_current_metadata input
     on input.module_installation_id=installation.module_installation_id and input.active
    and input.participant_id=installation.participant_id and input.privacy_domain_id=installation.privacy_domain_id
   where installation.participant_id=target.participant_id and installation.privacy_domain_id=target.privacy_domain_id
     and installation.state='ENABLED' and version.module_id='pc.config.assets'
   having count(*)=1
 ) configuration on true
 join lateral (
   select min(provider.provider_profile_id::text)::uuid provider_profile_id,
          min(provider.behavior_fingerprint) behavior_fingerprint
   from control.provider_profile provider
   where provider.participant_id=target.participant_id and provider.privacy_domain_id=target.privacy_domain_id
     and provider.state in ('QUALIFIED','ACTIVE')
     and exists(select 1 from jsonb_array_elements(configuration.resource_bindings) binding
       where binding->>'kind'='ProviderProfile' and binding->>'id'=provider.provider_profile_id::text
         and binding->>'digest'=provider.behavior_fingerprint
         and (binding->>'idempotencyClass'='GovernedWrite' or
           (not exists(select 1 from jsonb_array_elements(configuration.resource_bindings) other
             where other->>'kind'='ProviderProfile' and other ? 'idempotencyClass'))))
     and not exists(select 1 from jsonb_array_elements(configuration.resource_bindings) binding
       where binding->>'kind'='ProviderProfile' and not exists(
         select 1 from openpc.current_provider_evidence((binding->>'id')::uuid,binding->>'digest',
           'sha256:'||encode(configuration.configuration_digest,'hex'))))
   having count(*)=1
 ) provider on true
 join lateral (
   select min(plan.projection_plan_id::text)::uuid projection_plan_id,min(plan.plan_digest) plan_digest
   from control.projection_plan plan
   join control.indexer_profile indexer on indexer.indexer_profile_id=plan.indexer_profile_id
     and indexer.participant_id=plan.participant_id and indexer.privacy_domain_id=plan.privacy_domain_id
     and indexer.state in ('QUALIFIED','ACTIVE')
   where plan.participant_id=target.participant_id and plan.privacy_domain_id=target.privacy_domain_id
     and plan.state in ('VALIDATED','RUNNING') and plan.readiness='READY'
     and exists(select 1 from jsonb_array_elements(configuration.resource_bindings) binding
       where binding->>'kind'='ProjectionPlan' and binding->>'id'=plan.projection_plan_id::text
         and binding->>'digest'=plan.plan_digest)
   having count(*)=1 and openpc.runtime_configuration_requires_projection(configuration.resource_bindings)
   union all
   select null::uuid,null::text where not openpc.runtime_configuration_requires_projection(configuration.resource_bindings)
 ) projection on true`;

// The non-null expression preserves the existing indexed generation derivation.
// Absence is explicit and domain-separated; SQL NULL must never null the digest.
export const runtimeProjectionDigestSql =
  "coalesce(projection.plan_digest,'openpc:runtime:no-projection:v1')";
