import type { Pool } from 'pg';
import { selectPage, type ListRequest } from '../../../control-api/src/configuration/pagination.js';
import { inScope, assertActionIntent, type PublicApprovalScope } from './public-approval-store.js';

interface VersionRow {
  policyVersionId: string;
  policySetId: string;
  semanticVersion: string;
  normalizedPolicyDigest?: Buffer;
  dependencyClosureDigest?: Buffer;
  createdAt?: string;
  updatedAt: string;
}

/** An artifact must match the entire immutable version identity, not its digest alone. */
const versionTable = `(select v.*, v.created_at as updated_at,
  a.dependency_closure_digest
  from control.policy_version v
  join control.policy_artifact a on
    (a.participant_id,a.privacy_domain_id,a.policy_id,a.semantic_version,a.semantic_digest)=
    (v.participant_id,v.privacy_domain_id,v.policy_id,v.version,v.semantic_digest)) policy_versions`;

export function readPolicyVersions(
  pool: Pool,
  scope: PublicApprovalScope,
  request: ListRequest,
  summary = false,
) {
  return inScope(pool, scope, async (client) => {
    await assertActionIntent(client, scope, 'READ', ['policy-version']);
    return selectPage<
      VersionRow,
      {
        policyVersionId: string;
        policySetId: string;
        state: 'DRAFT';
        revision?: string;
        semanticVersion: string;
        normalizedPolicyDigest?: string;
        dependencyClosureDigest?: string;
        createdAt?: string;
        updatedAt: string;
      }
    >(
      client,
      {
        ...request,
        visibility: {
          participantId: scope.participantId,
          privacyDomainId: scope.privacyDomainId,
          principalId: scope.principalId,
          sessionId: scope.authority.sessionId,
          actionIntentId: 'ACT-POLICY_VERSIONS_READ_RESOURCE-V1',
        },
      },
      {
        table: versionTable,
        visibilityAlias: 'policy_versions',
        idColumn: 'policy_version_id',
        projection: `policy_version_id::text as "policyVersionId", policy_id::text as "policySetId",
        version as "semanticVersion", updated_at::text as "updatedAt"${summary ? '' : ', semantic_digest as "normalizedPolicyDigest", dependency_closure_digest as "dependencyClosureDigest", created_at::text as "createdAt"'}`,
        filterColumns: { policySetId: "'urn:openpc:policy-set:'||policy_id::text" },
        rowId: (row) => row.policyVersionId,
        rowUpdatedAt: (row) => row.updatedAt,
        map: (row) => {
          const base = {
            policyVersionId: `urn:openpc:policy-version:${row.policyVersionId}`,
            policySetId: `urn:openpc:policy-set:${row.policySetId}`,
            semanticVersion: row.semanticVersion,
            state: 'DRAFT' as const,
            updatedAt: new Date(row.updatedAt).toISOString().replace(/\.([0-9]{3})Z$/u, '.$1000Z'),
          };
          if (summary) return base;
          if (!row.normalizedPolicyDigest || !row.dependencyClosureDigest || !row.createdAt)
            throw new Error('Policy version details unavailable');
          return {
            policyVersionId: base.policyVersionId,
            policySetId: base.policySetId,
            semanticVersion: base.semanticVersion,
            state: base.state,
            revision: '1',
            normalizedPolicyDigest: `sha256:${row.normalizedPolicyDigest.toString('hex')}`,
            dependencyClosureDigest: `sha256:${row.dependencyClosureDigest.toString('hex')}`,
            createdAt: new Date(row.createdAt).toISOString().replace(/\.([0-9]{3})Z$/u, '.$1000Z'),
            updatedAt: base.updatedAt,
          };
        },
      },
    );
  });
}
