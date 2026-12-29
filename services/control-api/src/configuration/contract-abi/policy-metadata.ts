import type { PoolClient } from 'pg';
import { canonicalAbiBytes } from '../contract-assets.js';
import { sha256 } from '../digest.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';
import { eventMetadataAvailability, pinnedEventMetadataSchema } from './event-contracts.js';

/** Exact historical ABI custody is independent of current binding state.
 * Binding labels/addresses are reported as pinned only when the current owner
 * still has that exact revision. Callers authorize binding disclosure separately. */
export async function readPinnedPolicyEventMetadata(
  client: PoolClient,
  scope: {
    participantId: string;
    privacyDomainId: string;
    runtimeBindingId: string;
    bindingRevision: string;
    abiDigest: string;
  },
) {
  const abi = await client.query<{ canonicalAbi: readonly unknown[] }>(
    `select canonical_abi as "canonicalAbi" from control.abi_artifact
      where participant_id=$1 and privacy_domain_id=$2 and abi_digest=$3`,
    [scope.participantId, scope.privacyDomainId, scope.abiDigest],
  );
  if (
    abi.rowCount !== 0 &&
    (abi.rowCount !== 1 ||
      !abi.rows[0] ||
      sha256(canonicalAbiBytes(abi.rows[0].canonicalAbi)) !== scope.abiDigest)
  )
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
  const selected = await client.query<{
    revision: string;
    state: string;
    abiDigest: string;
    displayName: string;
    address: string;
    chainId: string;
  }>(
    `select binding.revision::text,binding.state,artifact.abi_digest as "abiDigest",
      logical.display_name as "displayName",binding.contract_address as address,binding.chain_id as "chainId"
      from control.contract_runtime_binding binding
      join control.abi_artifact artifact on (artifact.participant_id,artifact.privacy_domain_id,artifact.abi_artifact_id)=
        (binding.participant_id,binding.privacy_domain_id,binding.abi_artifact_id)
      join control.logical_contract_asset logical on (logical.participant_id,logical.privacy_domain_id,logical.logical_contract_id)=
        (binding.participant_id,binding.privacy_domain_id,binding.logical_contract_id)
      where binding.participant_id=$1 and binding.privacy_domain_id=$2 and binding.runtime_binding_id=$3`,
    [scope.participantId, scope.privacyDomainId, scope.runtimeBindingId],
  );
  if (selected.rowCount !== 0 && selected.rowCount !== 1)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
  const binding = selected.rows[0];
  const current =
    binding?.state === 'BOUND' &&
    binding.revision === scope.bindingRevision &&
    binding.abiDigest === scope.abiDigest;
  return {
    canonicalAbi: abi.rows[0]?.canonicalAbi ?? null,
    metadata: pinnedEventMetadataSchema.parse({
      bindingStatus: current
        ? eventMetadataAvailability.current
        : eventMetadataAvailability.unavailable,
      abiStatus: abi.rows[0]
        ? eventMetadataAvailability.available
        : eventMetadataAvailability.unavailable,
      currentBindingRevision: binding?.revision ?? null,
      currentBindingState: binding?.state ?? null,
      contractName: current ? binding.displayName : null,
      contractAddress: current ? binding.address : null,
      chainId: current ? binding.chainId : null,
    }),
  };
}
