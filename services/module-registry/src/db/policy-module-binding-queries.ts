import type { PoolClient } from 'pg';
import type { PolicySemanticDocument } from '../domain/policy-semantics.js';

/** Repeated generations of identical configuration do not change its identity. */
export function readPolicyModuleBinding(
  client: PoolClient,
  scope: Pick<PolicySemanticDocument, 'participantId' | 'privacyDomainId'>,
  binding: PolicySemanticDocument['moduleBindings'][number],
  requireActive: boolean,
) {
  return client.query<{ manifest: Buffer }>(
    `select version.release_manifest_json as manifest
       from control.module_installation installation
       join control.module_version version using(module_version_id)
      where installation.participant_id=$1 and installation.privacy_domain_id=$2
        and version.module_id=$3 and version.semantic_version=$4
        and version.manifest_digest=$5
        and installation.state in ('ADMITTED','INSTALLED_DISABLED','ENABLED')
        and installation.admission_dependency_digest is not null
        and version.release_payload_cbor is not null
        and exists (
          select 1 from control.module_configuration_generation configuration
           where configuration.module_installation_id=installation.module_installation_id
             and configuration.participant_id=installation.participant_id
             and configuration.privacy_domain_id=installation.privacy_domain_id
             and configuration.configuration_digest=$6
             and ($7::boolean=false or configuration.active=true))
        and ($7::boolean=false or (installation.state='ENABLED'
          and installation.active_manifest_digest=version.manifest_digest))`,
    [
      scope.participantId,
      scope.privacyDomainId,
      binding.moduleId,
      binding.semanticVersion,
      Buffer.from(binding.manifestDigest.slice(7), 'hex'),
      Buffer.from(binding.configurationDigest.slice(7), 'hex'),
      requireActive,
    ],
  );
}
