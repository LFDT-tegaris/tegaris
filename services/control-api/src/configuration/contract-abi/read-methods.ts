import type { PoolClient } from 'pg';
import { assertAbiContainsFunction, functionSignature } from '../contract-assets.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';
import {
  allocationAllows,
  allocationAvailability,
  readAllocationCeiling,
} from '../platform-contract-catalogue/allocation-ceiling.js';
import { readBoundAbi } from './read-events.js';
import { bindingMethodDefinitionsSchema } from './binding-definitions.js';

/** The existing binding read permission and Participant RLS own this read.
 * Original ABI bytes stay intact; current allocation limits selectable methods. */
export async function readBindingMethods(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string; runtimeBindingId: string },
  includeAbi = false,
) {
  const ceiling = await readAllocationCeiling(client, scope, true);
  if (ceiling === null)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
  const row = await readBoundAbi(client, scope);
  const signatures: string[] = [];
  for (const item of row.canonical_abi) {
    if (typeof item !== 'object' || item === null || !('type' in item) || item.type !== 'function')
      continue;
    const signature = functionSignature(item);
    if (!signature) throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
    signatures.push(signature);
  }
  if (signatures[0]) assertAbiContainsFunction(row.canonical_abi, signatures[0]);
  return bindingMethodDefinitionsSchema.parse({
    runtimeBindingId: `urn:openpc:resource:${scope.runtimeBindingId}`,
    bindingRevision: row.revision,
    abiDigest: row.abi_digest,
    ...(includeAbi
      ? {
          definitions: row.canonical_abi.filter((item) => {
            const signature = functionSignature(item);
            return signature !== undefined && allocationAllows(ceiling, 'METHOD', signature);
          }),
        }
      : {}),
    availability: allocationAvailability(ceiling),
    allocation: !ceiling?.allocationId
      ? null
      : {
          allocationId: `urn:openpc:resource:${ceiling.allocationId}`,
          revision: ceiling.revision ?? null,
          state: ceiling.state,
          sourceVersion: ceiling.sourceVersion ?? null,
        },
    signatures: signatures.filter((signature) => allocationAllows(ceiling, 'METHOD', signature)),
  });
}
