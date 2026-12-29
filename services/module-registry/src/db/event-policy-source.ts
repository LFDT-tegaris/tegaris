import type { PoolClient } from 'pg';
import { participantAdministrativeReadActions } from '../../../../packages/security-kernel/src/administrative-operations.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';
import type { PublicApprovalScope } from './public-approval-store.js';
import { validatePolicySemantics } from '../domain/policy-semantics.js';
import { ContractError, policyErrors } from '../domain/errors.js';

export async function assertEventPolicySourceRead(
  client: PoolClient,
  scope: PublicApprovalScope,
  versionId: string,
) {
  const result = await client.query(
    `select 1 from control.policy_version version where version.participant_id=$1
      and version.privacy_domain_id=$2 and version.policy_version_id=$3
      and ${resourceReadAuthoritySql(participantAdministrativeReadActions.policyVersion, 'version.policy_version_id')}`,
    [
      scope.participantId,
      scope.privacyDomainId,
      versionId,
      scope.principalId,
      scope.authority.sessionId,
    ],
  );
  if (result.rowCount !== 1)
    throw new ContractError(policyErrors.unavailableAuthority, 'Event source unavailable');
}

/** Immutable owner record, independent of today's ABI/binding state. Callers
 * enforce disclosure before returning its content; internal guards disclose none.
 * Versions are immutable. Mutable admission/identity fences belong to the caller;
 * a metadata read must not require UPDATE privilege merely to lock this row. */
export async function readEventPolicySource(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  versionId: string,
) {
  const result = await client.query<{
    policyId: string;
    version: string;
    bytes: Buffer;
    digest: Buffer;
  }>(
    `select policy_id::text as "policyId",version,semantic_cbor as bytes,semantic_digest as digest
      from control.policy_version where participant_id=$1 and privacy_domain_id=$2
        and policy_version_id=$3`,
    [scope.participantId, scope.privacyDomainId, versionId],
  );
  const row = result.rows[0];
  if (result.rowCount !== 1 || !row)
    throw new ContractError(policyErrors.invalidSemantics, 'Event source unavailable');
  const source = validatePolicySemantics(Array.from(row.bytes), 'DECODE_SEMANTICS');
  if (
    !source.digest.equals(row.digest) ||
    source.document.participantId !== scope.participantId ||
    source.document.privacyDomainId !== scope.privacyDomainId
  )
    throw new ContractError(policyErrors.invalidSemantics, 'Event source provenance rejected');
  return { policyId: row.policyId, semanticVersion: row.version, document: source.document };
}
