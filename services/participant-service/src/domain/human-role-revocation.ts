import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { isProtectedAdministrator } from '../../../identity-service/src/domain/protected-administrators.js';
import { ParticipantKernelError } from './participant-errors.js';

const roleRevokedSessionReason = 'role-revoked';

/** Only direct, non-delegable human administrative assignments are supported.
 * Workload and group invalidation need their own runtime freshness boundary. */
export async function affectedHumanRoleMembers(
  client: PoolClient,
  participantId: string,
  assignmentIds: readonly string[],
): Promise<string[]> {
  if (assignmentIds.length === 0) return [];
  const rows = await client.query<{
    principal_id: string;
    kind: string;
    role_id: string | null;
    authority_group_id: string | null;
    assignment_depth: number;
    envelope_depth: number;
    assignment_runtime: string[];
    envelope_runtime: string[];
    has_descendants: boolean;
  }>(
    `select a.principal_id,principal.kind,a.role_id,a.authority_group_id,
       a.onward_delegation_depth assignment_depth,e.onward_delegation_depth envelope_depth,
       a.runtime_capability_ids assignment_runtime,e.runtime_capability_ids envelope_runtime,
       exists (select 1 from control.delegation d
         where d.participant_id=a.participant_id and d.parent_assignment_id=a.assignment_id
           and d.state in ('ACTIVE','SUSPENDED')) has_descendants
     from control.assignment a
     join control.principal principal on principal.participant_id=a.participant_id
       and principal.principal_id=a.principal_id
     join control.authority_envelope e on e.participant_id=a.participant_id
       and e.authority_envelope_id=a.authority_envelope_id
     where a.participant_id=$1 and a.assignment_id=any($2::uuid[])
       and a.state in ('ACTIVE','SUSPENDED')
     order by a.assignment_id for update of a`,
    [participantId, assignmentIds],
  );
  if (rows.rows.length !== assignmentIds.length)
    throw new ParticipantKernelError(onboardingErrors.unavailableAuthority);
  for (const row of rows.rows) {
    if (
      row.kind !== 'USER' ||
      row.role_id === null ||
      row.authority_group_id !== null ||
      row.assignment_depth !== 0 ||
      row.envelope_depth !== 0 ||
      row.assignment_runtime.length !== 0 ||
      row.envelope_runtime.length !== 0 ||
      row.has_descendants ||
      (await isProtectedAdministrator(client, participantId, row.principal_id))
    )
      throw new ParticipantKernelError(onboardingErrors.unavailableAuthority);
  }
  return [...new Set(rows.rows.map((row) => row.principal_id))];
}

export async function revokeAffectedHumanSessions(
  client: PoolClient,
  participantId: string,
  principalIds: readonly string[],
): Promise<void> {
  if (principalIds.length === 0) return;
  await client.query(
    `update control.session set state='REVOKED',session_epoch=session_epoch+1,
       row_version=row_version+1,updated_at=clock_timestamp(),revoked_at=clock_timestamp(),
       revoked_reason=$3
     where participant_id=$1 and principal_id=any($2::uuid[])
       and state in ('AUTHENTICATING','ACTIVE','STEP_UP_REQUIRED')`,
    [participantId, principalIds, roleRevokedSessionReason],
  );
}
