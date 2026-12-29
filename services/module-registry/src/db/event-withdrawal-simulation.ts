import type { PoolClient } from 'pg';
import { contractReadActions } from '../../../../packages/security-kernel/src/contract-read-actions.js';
import { participantAdministrativeReadActions } from '../../../../packages/security-kernel/src/administrative-operations.js';
import { canonicalAbiBytes } from '../../../control-api/src/configuration/contract-assets.js';
import { readPinnedPolicyEventMetadata } from '../../../control-api/src/configuration/contract-abi/policy-metadata.js';
import type { AuthorizedPolicyActor } from '../policy-http.js';
import type { PolicySemanticDocument } from '../domain/policy-semantics.js';
import type { WithdrawalSimulationSource } from '../domain/event-withdrawal-simulation.js';
import { eventPolicyIdentity } from '../domain/event-policy-identity.js';
import { policySemanticSchemaVersions } from '../domain/policy-semantic-schema.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';
import { readEventPolicySource } from './event-policy-source.js';

export async function loadWithdrawalSimulationSource(
  client: PoolClient,
  document: PolicySemanticDocument,
  actor: AuthorizedPolicyActor,
): Promise<WithdrawalSimulationSource | undefined> {
  const composition = document.eventComposition;
  if (
    document.schemaVersion !== policySemanticSchemaVersions.eventLifecycle ||
    composition?.kind !== 'WITHDRAW'
  )
    return undefined;
  const sourceId = composition.sourcePolicyVersionId;
  if (!sourceId) throw new ContractError(policyErrors.invalidSemantics);
  const identity = eventPolicyIdentity(document, composition.ownerPolicyId);
  const permitted = await client.query<{ allowed: boolean }>(
    `select exists(select 1 from control.policy_version version
      where version.participant_id=$1 and version.privacy_domain_id=$2 and version.policy_version_id=$3
        and ${resourceReadAuthoritySql(participantAdministrativeReadActions.policyVersion, 'version.policy_version_id')})
      and exists(select 1 from control.contract_runtime_binding binding
        where binding.participant_id=$1 and binding.privacy_domain_id=$2 and binding.runtime_binding_id=$6
        and ${resourceReadAuthoritySql(contractReadActions.binding, 'binding.runtime_binding_id')}) as allowed`,
    [
      document.participantId,
      document.privacyDomainId,
      sourceId,
      actor.principalId,
      actor.sessionId,
      identity.bindingId,
    ],
  );
  if (permitted.rowCount !== 1 || permitted.rows[0]?.allowed !== true)
    throw new ContractError(
      policyErrors.unavailableAuthority,
      'Withdrawal simulation context unavailable',
    );
  const source = await readEventPolicySource(client, document, sourceId);
  const original = eventPolicyIdentity(source.document, composition.ownerPolicyId);
  if (
    source.policyId !== composition.ownerPolicyId ||
    original.roleId !== identity.roleId ||
    original.bindingId !== identity.bindingId ||
    original.bindingRevision !== identity.bindingRevision ||
    original.abiDigest !== identity.abiDigest
  )
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Withdrawal simulation relationship rejected',
    );
  const metadata = await readPinnedPolicyEventMetadata(client, {
    ...document,
    runtimeBindingId: identity.bindingId,
    bindingRevision: identity.bindingRevision,
    abiDigest: identity.abiDigest,
  });
  if (metadata.canonicalAbi === null)
    throw new ContractError(policyErrors.invalidSemantics, 'Historical event ABI unavailable');
  return {
    sourcePolicyVersionId: sourceId,
    document: source.document,
    canonicalAbiBytes: Array.from(canonicalAbiBytes(metadata.canonicalAbi)),
  };
}
