import type { Pool } from 'pg';
import { participantAdministrativeReadActions } from '../../../../packages/security-kernel/src/administrative-operations.js';
import { selectPage, type ListRequest } from '../../../control-api/src/configuration/pagination.js';
import { inScope, assertActionIntent, type PublicApprovalScope } from './public-approval-store.js';

interface BaseRow {
  generationId: string;
  generationDigest: Buffer;
  policyVersionId: string;
  policySetId: string;
  name: string;
  semanticVersion: string;
  updatedAt: string;
}

/** Stored active source selection, with per-version authority before pagination.
 * ACTIVE describes the owner record; it does not attest current native serving. */
export function readEventAuthoringBases(pool: Pool, scope: PublicApprovalScope, list: ListRequest) {
  return inScope(pool, scope, async (client) => {
    await assertActionIntent(client, scope, 'READ', ['policy-version']);
    return selectPage<
      BaseRow,
      {
        generationId: string;
        generationDigest: string;
        policyVersionId: string;
        policySetId: string;
        name: string;
        semanticVersion: string;
      }
    >(
      client,
      {
        ...list,
        visibility: {
          participantId: scope.participantId,
          privacyDomainId: scope.privacyDomainId,
          principalId: scope.principalId,
          sessionId: scope.authority.sessionId,
          actionIntentId: participantAdministrativeReadActions.policyVersion,
        },
      },
      {
        table: `(select version.*,version.created_at as updated_at,policy.policy_name,
        generation.policy_generation_id,generation.generation_digest
        from control.policy_version version join control.policy_generation generation
          on (generation.participant_id,generation.privacy_domain_id,generation.policy_version_id)=
             (version.participant_id,version.privacy_domain_id,version.policy_version_id)
        join control.policy policy on (policy.participant_id,policy.privacy_domain_id,policy.policy_id)=
             (version.participant_id,version.privacy_domain_id,version.policy_id)
        where generation.state='ACTIVE' and generation.active) event_authoring_base`,
        visibilityAlias: 'event_authoring_base',
        idColumn: 'policy_version_id',
        projection: `policy_generation_id::text as "generationId",generation_digest as "generationDigest",
        policy_version_id::text as "policyVersionId",policy_id::text as "policySetId",policy_name as name,
        version as "semanticVersion",updated_at::text as "updatedAt"`,
        filterColumns: {},
        rowId: (row) => row.policyVersionId,
        rowUpdatedAt: (row) => row.updatedAt,
        map: (row) => ({
          generationId: row.generationId,
          generationDigest: `sha256:${row.generationDigest.toString('hex')}`,
          policyVersionId: row.policyVersionId,
          policySetId: `urn:openpc:policy-set:${row.policySetId}`,
          name: row.name,
          semanticVersion: row.semanticVersion,
        }),
      },
    );
  });
}
