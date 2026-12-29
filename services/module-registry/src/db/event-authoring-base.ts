import type { PoolClient } from 'pg';
import { ContractError, policyErrors } from '../domain/errors.js';
import {
  validatePolicySemantics,
  type PolicySemanticDocument,
} from '../domain/policy-semantics.js';
import { policySemanticSchemaVersions } from '../domain/policy-semantic-schema.js';
import type { EventPolicyAuthoring } from '../event-policy-contract.js';

/** Lock the selected active generation. Reject a stale selection instead of
 * silently switching generations or starting an empty composition. */
export async function readEventAuthoringBase(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  predecessor: EventPolicyAuthoring['predecessor'],
): Promise<PolicySemanticDocument> {
  if (predecessor === null)
    return {
      schemaVersion: policySemanticSchemaVersions.roleEvents,
      ...scope,
      moduleBindings: [],
      rpcPolicies: [],
      contractPolicies: [],
      requiredFacts: [],
    };
  const selected = await client.query<{ semanticCbor: Buffer; semanticDigest: Buffer }>(
    `select version.semantic_cbor as "semanticCbor",version.semantic_digest as "semanticDigest"
       from control.policy_generation generation join control.policy_version version
         on (version.participant_id,version.privacy_domain_id,version.policy_version_id)=
            (generation.participant_id,generation.privacy_domain_id,generation.policy_version_id)
      where generation.participant_id=$1 and generation.privacy_domain_id=$2
        and generation.policy_generation_id=$3 and generation.generation_digest=$4
        and generation.policy_version_id=$5 and generation.state='ACTIVE' and generation.active
      for share of generation`,
    [
      scope.participantId,
      scope.privacyDomainId,
      predecessor.generationId,
      Buffer.from(predecessor.generationDigest.slice(7), 'hex'),
      predecessor.policyVersionId,
    ],
  );
  const row = selected.rows[0];
  if (selected.rowCount !== 1 || !row)
    throw new ContractError(policyErrors.invalidSemantics, 'Composition predecessor changed');
  const source = validatePolicySemantics(Array.from(row.semanticCbor), 'DECODE_SEMANTICS');
  if (
    !source.digest.equals(row.semanticDigest) ||
    source.document.participantId !== scope.participantId ||
    source.document.privacyDomainId !== scope.privacyDomainId
  )
    throw new ContractError(policyErrors.invalidSemantics, 'Composition predecessor unavailable');
  return source.document;
}
