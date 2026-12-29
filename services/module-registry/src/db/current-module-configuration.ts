/** Select the serving configuration while retaining older/inactive generations.
 * Aliases are fixed owning-query identifiers; caller values stay parameterized. */
export const currentModuleConfigurationJoinSql = `join lateral (
  select current_generation.* from control.module_configuration_generation current_generation
  where current_generation.module_installation_id=installation.module_installation_id
    and current_generation.participant_id=installation.participant_id
    and current_generation.privacy_domain_id=installation.privacy_domain_id
  order by current_generation.active desc,current_generation.generation desc
  limit 1
) configuration on true`;
