import type { PoolClient } from 'pg';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { ParticipantKernelError } from './participant-errors.js';

/** Removal classifies stored provenance, not eligibility for a new grant.
 * The caller already holds the Participant/assignment mutation fences. */
export async function isDirectRuntimeAssignmentRevocation(
  client: PoolClient,
  participantId: string,
  assignmentId: string,
  platform: boolean,
): Promise<boolean> {
  const result = await client.query<{
    role_class: string | null;
    bootstrap_mandate_id: string | null;
    kind: string;
    authority_group_id: string | null;
    action_intent_ids: string[];
    depth: number;
    representation: string;
    same_privacy: boolean;
    has_descendants: boolean;
  }>(
    `select r.role_class,r.bootstrap_mandate_id,p.kind,a.authority_group_id,
       a.action_intent_ids,a.onward_delegation_depth depth,e.representation,
       a.privacy_domain_ids=ARRAY[openpc.current_privacy_domain_id()::text] same_privacy,
       exists(select 1 from control.delegation d where d.participant_id=a.participant_id
         and d.parent_assignment_id=a.assignment_id and d.state in ('ACTIVE','SUSPENDED')) has_descendants
     from control.assignment a
     join control.principal p on p.participant_id=a.participant_id and p.principal_id=a.principal_id
     join control.authority_envelope e on e.participant_id=a.participant_id
       and e.authority_envelope_id=a.authority_envelope_id
     left join control.authority_role r on r.participant_id=a.participant_id and r.role_id=a.role_id
     where a.participant_id=$1 and a.assignment_id=$2 and a.state in ('ACTIVE','SUSPENDED')
     for update of a`,
    [participantId, assignmentId],
  );
  const row = result.rows[0];
  if (!row || row.role_class !== authorityRoleClasses.runtime) return false;
  if (
    platform ||
    row.bootstrap_mandate_id !== null ||
    row.kind !== 'USER' ||
    row.authority_group_id !== null ||
    row.action_intent_ids.length !== 0 ||
    row.depth !== 0 ||
    row.representation !== 'TYPED_V1' ||
    !row.same_privacy ||
    row.has_descendants
  )
    throw new ParticipantKernelError(onboardingErrors.unavailableAuthority);
  return true;
}
