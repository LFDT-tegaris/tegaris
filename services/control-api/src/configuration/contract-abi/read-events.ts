import type { PoolClient } from 'pg';
import { canonicalAbiBytes, eventSignature } from '../contract-assets.js';
import { sha256 } from '../digest.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';
import { describeAbiEvents } from './event-catalogue.js';
import { bindingEventDefinitionsSchema } from './binding-definitions.js';
import {
  allocationAllows,
  allocationAvailability,
  readAllocationCeiling,
} from '../platform-contract-catalogue/allocation-ceiling.js';
export { bindingEventCatalogueSchema } from './event-contracts.js';

/** Called inside the binding owner's scoped authorized read transaction. */
export async function readBindingEvents(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string; runtimeBindingId: string },
  includeAbi = false,
) {
  const ceiling = await readAllocationCeiling(client, scope, true);
  if (ceiling === null)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
  const row = await readBoundAbi(client, scope);
  return bindingEventDefinitionsSchema.parse({
    runtimeBindingId: `urn:openpc:resource:${scope.runtimeBindingId}`,
    bindingRevision: row.revision,
    abiDigest: row.abi_digest,
    ...(includeAbi
      ? {
          definitions: row.canonical_abi.filter((item) => {
            const signature = eventSignature(item);
            return signature !== undefined && allocationAllows(ceiling, 'EVENT', signature);
          }),
        }
      : {}),
    availability: allocationAvailability(ceiling),
    sourceVersion: ceiling?.allocationId ? (ceiling.sourceVersion ?? null) : null,
    events: describeAbiEvents(row.canonical_abi).filter((event) =>
      allocationAllows(ceiling, 'EVENT', event.signature),
    ),
  });
}

/** Internal configuration-owner read; policy materialization may hold a shared
 * row lock inside its existing mutation transaction. Public GETs remain read-only. */
export async function readBoundAbi(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string; runtimeBindingId: string },
  lock = false,
) {
  const selected = await client.query<{
    revision: string;
    abi_digest: string;
    canonical_abi: readonly unknown[];
    contract_address: string;
    chain_id: string;
    display_name: string;
  }>(
    `select binding.revision::text,artifact.abi_digest,artifact.canonical_abi,
            binding.contract_address,binding.chain_id,logical.display_name
       from control.contract_runtime_binding binding
       join control.abi_artifact artifact
         on artifact.abi_artifact_id=binding.abi_artifact_id
        and artifact.participant_id=binding.participant_id
        and artifact.privacy_domain_id=binding.privacy_domain_id
       join control.logical_contract_asset logical on logical.logical_contract_id=binding.logical_contract_id
        and logical.participant_id=binding.participant_id and logical.privacy_domain_id=binding.privacy_domain_id
      where binding.participant_id=$1 and binding.privacy_domain_id=$2
        and binding.runtime_binding_id=$3 and binding.state='BOUND'
        ${lock ? 'for share of binding,artifact' : ''}`,
    [scope.participantId, scope.privacyDomainId, scope.runtimeBindingId],
  );
  const row = selected.rows[0];
  if (
    selected.rowCount !== 1 ||
    !row ||
    sha256(canonicalAbiBytes(row.canonical_abi)) !== row.abi_digest
  )
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
  return row;
}
