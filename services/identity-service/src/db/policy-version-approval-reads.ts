import type { PoolClient } from 'pg';
import { policyVersionCreateOperation } from '@openpc/security-kernel';

export interface PolicyVersionApprovalSubject {
  readonly policyVersionId: string;
  readonly policyId: string;
  readonly makerPrincipalId: string;
  readonly digest: Buffer;
  readonly createdAt: Date;
  readonly checkerPrincipalId?: string | null;
}
interface Scope {
  readonly participantId: string;
  readonly privacyDomainId: string;
}

const versionColumns = `version.policy_version_id::text as "policyVersionId",
  version.policy_id::text as "policyId", version.created_by_principal_id::text as "makerPrincipalId",
  version.semantic_digest as digest, version.created_at as "createdAt"`;

/** Immutable version resolution, not permission. The caller fences the exact
 * maker/checker grant and the current signed foundation policy separately. */
export async function readPolicyVersionApprovalByDigest(
  client: PoolClient,
  scope: Scope,
  digest: Buffer,
  makerPrincipalId: string,
): Promise<PolicyVersionApprovalSubject | undefined> {
  const rows = await client.query<PolicyVersionApprovalSubject>(
    `select ${versionColumns} from control.policy_version version
      where version.participant_id=$1 and version.privacy_domain_id=$2
        and version.semantic_digest=$3 and version.created_by_principal_id=$4
        and version.state='IMMUTABLE_VERSION'`,
    [scope.participantId, scope.privacyDomainId, digest, makerPrincipalId],
  );
  return rows.rowCount === 1 ? rows.rows[0] : undefined;
}

export async function readPolicyVersionApprovalByRequest(
  client: PoolClient,
  scope: Scope,
  approvalRequestId: string,
): Promise<PolicyVersionApprovalSubject | undefined> {
  const rows = await client.query<PolicyVersionApprovalSubject>(
    `select ${versionColumns},approval.checker_principal_id::text as "checkerPrincipalId" from control.approval_request approval
     join control.policy_version version on version.participant_id=approval.participant_id
       and version.privacy_domain_id=approval.privacy_domain_id
       and version.policy_version_id=approval.subject_id and version.semantic_digest=approval.subject_digest
       and version.created_by_principal_id=approval.maker_principal_id
     where approval.participant_id=$1 and approval.privacy_domain_id=$2
       and approval.approval_request_id=$3 and approval.subject_type='POLICY_VERSION'
       and approval.action_intent_id='ACT-POLICY_APPROVE_REQUEST-V1' and approval.subject_version='1'
       and approval.state in ('OPEN','APPROVED') and approval.expires_at>clock_timestamp()
       and version.state='IMMUTABLE_VERSION'`,
    [scope.participantId, scope.privacyDomainId, approvalRequestId],
  );
  return rows.rowCount === 1 ? rows.rows[0] : undefined;
}

export function policyVersionApprovalOperation(subject: PolicyVersionApprovalSubject) {
  return { ...policyVersionCreateOperation, resourceId: subject.policyId };
}
