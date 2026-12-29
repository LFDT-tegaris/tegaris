import type { Pool } from 'pg';
import { ContractError } from '../domain/errors.js';
import { assertActionIntent, inScope, type PublicApprovalScope } from './public-approval-store.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';

export interface ReleaseLifecycleReferences {
  readonly releaseBundleId: string;
  readonly approvalRequestId: string | null;
  readonly latestActivationOccurrenceId: string | null;
}

/** Exact stored relationships; never infer completion or scan unrelated collections. */
export function getPublicReleaseLifecycleReferences(
  pool: Pool,
  scope: PublicApprovalScope,
  id: string,
): Promise<ReleaseLifecycleReferences> {
  return inScope(pool, scope, async (client) => {
    await assertActionIntent(client, scope, 'READ', ['release-bundles']);
    const result = await client.query<{
      approvalRequestId: string | null;
      latestActivationOccurrenceId: string | null;
    }>(
      `select
        (select approval.approval_request_id::text
           from control.approval_request approval
          where approval.participant_id=bundle.participant_id
            and approval.privacy_domain_id=bundle.privacy_domain_id
            and approval.approval_request_id=bundle.approval_request_id
            and ${resourceReadAuthoritySql('ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1', 'approval.approval_request_id')}) as "approvalRequestId",
        (select latest.activation_occurrence_id::text
           from (select occurrence.activation_occurrence_id
                   from control.policy_activation_occurrence occurrence
                  where occurrence.participant_id=bundle.participant_id
                    and occurrence.privacy_domain_id=bundle.privacy_domain_id
                    and occurrence.release_bundle_id=bundle.release_bundle_id
                  order by occurrence.created_at desc,occurrence.activation_occurrence_id desc
                  limit 1) latest
          where ${resourceReadAuthoritySql('ACT-ACTIVATION_OCCURRENCES_READ_RESOURCE-V1', 'latest.activation_occurrence_id')}) as "latestActivationOccurrenceId"
       from control.policy_release_bundle bundle
       where bundle.participant_id=$1 and bundle.privacy_domain_id=$2 and bundle.release_bundle_id=$3`,
      [
        scope.participantId,
        scope.privacyDomainId,
        id,
        scope.principalId,
        scope.authority.sessionId,
      ],
    );
    const row = result.rows[0];
    if (result.rowCount !== 1 || !row) throw new ContractError('PC-POLICY-2001');
    const urn = (value: string | null) => (value === null ? null : `urn:openpc:resource:${value}`);
    return {
      releaseBundleId: `urn:openpc:resource:${id}`,
      approvalRequestId: urn(row.approvalRequestId),
      latestActivationOccurrenceId: urn(row.latestActivationOccurrenceId),
    };
  });
}
