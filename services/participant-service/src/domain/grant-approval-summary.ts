import type { PoolClient } from 'pg';
import { grantAttemptIntegrityColumns, grantAttemptJoins } from './grant-proposal-attempt.js';
import {
  onboardingOperations,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { ParticipantKernelError } from './participant-errors.js';
import {
  grantApprovalSummary,
  type GrantApprovalSelector,
  type GrantApprovalSummarySource,
} from '../contracts/grant-approval-summary.js';

/** Reads compact data only; the caller must authorize and fence before disclosure. */
export async function readGrantApprovalSummaries(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  selectors: readonly GrantApprovalSelector[],
): Promise<GrantApprovalSummarySource[]> {
  if (!selectors.length) return [];
  const result = await client.query<{
    approval_id: string;
    candidate_digest: string;
    resource_id: string;
    operation: string;
    principal_id: string | null;
    role_id: string | null;
    scoped: boolean;
    has_capabilities: boolean;
    child_count: number;
    predecessor_valid: boolean;
    successor_valid: boolean;
    successor_id: string | null;
  }>(
    `with requested as (
      select * from unnest($3::uuid[], $4::bytea[]) as r(approval_id, digest)
    ) select requested.approval_id::text, 'sha256:'||encode(c.candidate_digest,'hex') candidate_digest,
      c.resource_id::text, c.catalog_operation_id operation,
      case when c.catalog_operation_id=any($5::text[]) then
        coalesce(c.candidate_document->>'principalId', c.candidate_document->>'granteeId')
        else coalesce(a.principal_id,d.delegate_principal_id)::text end principal_id,
      case when c.catalog_operation_id=any($5::text[]) then c.candidate_document->>'roleId'
        else a.role_id end role_id,
      case when c.catalog_operation_id=any($5::text[]) then
        c.candidate_document->'privacyDomainIds'=jsonb_build_array($2::text)
        else coalesce(a.privacy_domain_ids,d.privacy_domain_ids)=ARRAY[$2::text] end scoped,
      case when c.catalog_operation_id=any($5::text[]) then
        jsonb_array_length(coalesce(c.candidate_document->'capabilityIds','[]'::jsonb))>0
        else coalesce(cardinality(coalesce(a.runtime_capability_ids,d.runtime_capability_ids)),0)>0 end has_capabilities,
      successor_approval.approval_request_id::text successor_id,
      ${grantAttemptIntegrityColumns}
    ${grantAttemptJoins}
    join requested on requested.digest=c.candidate_digest and requested.approval_id=own.approval_request_id
    left join control.assignment a on c.catalog_operation_id=any($6::text[]) and a.participant_id=c.participant_id and a.assignment_id=c.resource_id
    left join control.delegation d on c.catalog_operation_id=$7 and d.participant_id=c.participant_id and d.delegation_id=c.resource_id
    where c.participant_id=$1 and c.privacy_domain_id=$2::uuid and c.catalog_operation_id=any($8::text[])
    for share of c`,
    [
      participantId,
      privacyDomainId,
      selectors.map((s) => s.approvalRequestId),
      selectors.map((s) => Buffer.from(s.candidateDigest.slice(7), 'hex')),
      [onboardingOperations.createAssignment, onboardingOperations.issueDelegation],
      [onboardingOperations.revokeAssignment, onboardingOperations.narrowAssignmentScope],
      onboardingOperations.revokeDelegation,
      [
        onboardingOperations.createAssignment,
        onboardingOperations.narrowAssignmentScope,
        onboardingOperations.revokeAssignment,
        onboardingOperations.issueDelegation,
        onboardingOperations.revokeDelegation,
      ],
    ],
  );
  const found = new Map<string, GrantApprovalSummarySource>();
  for (const row of result.rows) {
    if (
      found.has(row.approval_id) ||
      !row.predecessor_valid ||
      !row.successor_valid ||
      row.child_count > 1 ||
      (row.child_count === 1) !== (row.successor_id !== null)
    )
      throw new ParticipantKernelError(onboardingErrors.resourceNotFound);
    if (!row.scoped) continue;
    const kind = row.operation.includes('ASSIGNMENT') ? 'assignment' : 'delegation';
    const value = grantApprovalSummary.parse({
      approvalRequestId: row.approval_id,
      candidateDigest: row.candidate_digest,
      mutation:
        row.operation === onboardingOperations.narrowAssignmentScope
          ? 'NARROW_SCOPE'
          : row.operation.endsWith('REVOKE')
            ? 'REVOKE'
            : 'CREATE',
      kind,
      principalId: row.principal_id,
      roleId: kind === 'assignment' ? (row.role_id?.slice(-36) ?? null) : null,
    });
    found.set(row.approval_id, {
      ...value,
      resourceId: row.resource_id,
      requiresOther: kind !== 'assignment' || !row.role_id || row.has_capabilities,
    });
  }
  return selectors.flatMap((s) => {
    const row = found.get(s.approvalRequestId);
    return row ? [row] : [];
  });
}
