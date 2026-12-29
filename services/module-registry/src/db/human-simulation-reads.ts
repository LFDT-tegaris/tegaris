import type { PoolClient } from 'pg';
import { currentPlatformEnvelopeSql } from '../../../identity-service/src/db/current-platform-envelope.js';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';

export interface HumanSimulationAssignment {
  readonly identitySubjectId: string;
  readonly principalId: string;
  readonly assignmentId: string;
  readonly roleId: string;
  readonly envelopeId: string;
}
/** Same source-owner client and Participant UPDATE fence as simulation. No
 * credential or browser-session row is substituted for the human membership. */
export async function readHumanSimulationAssignment(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    identitySubjectId: string;
    assignmentId: string;
    capability: string;
  },
) {
  const rows = await client.query<HumanSimulationAssignment>(
    `select member.identity_subject_id::text as "identitySubjectId",principal.principal_id::text as "principalId",
  assignment.assignment_id::text as "assignmentId",assignment.role_id as "roleId",envelope.authority_envelope_id::text as "envelopeId"
  from control.participant_membership member join control.principal principal on principal.participant_id=member.participant_id and principal.principal_id=member.membership_id
  join control.assignment assignment on assignment.participant_id=principal.participant_id and assignment.principal_id=principal.principal_id
  join control.authority_role role on role.participant_id=assignment.participant_id and role.role_id=assignment.role_id
  join control.authority_envelope envelope on envelope.participant_id=assignment.participant_id and envelope.authority_envelope_id=assignment.authority_envelope_id
  where member.participant_id=$1 and member.identity_subject_id=$3 and assignment.assignment_id=$4
   and principal.kind='USER' and principal.state='ACTIVE' and assignment.state='ACTIVE'
   and assignment.valid_during @> transaction_timestamp() and assignment.authority_group_id is null
   and $2::text=any(assignment.privacy_domain_ids) and $5::text=any(assignment.runtime_capability_ids)
   and role.role_class='${authorityRoleClasses.runtime}' and role.state='ACTIVE' and $5::text=any(role.runtime_capability_ids)
   and envelope.state='ACTIVE' and envelope.representation='TYPED_V1' and envelope.valid_from<=transaction_timestamp()
   and (envelope.valid_until is null or envelope.valid_until>transaction_timestamp())
   and $2::text=any(envelope.privacy_domain_ids) and $5::text=any(envelope.runtime_capability_ids)
   and ${currentPlatformEnvelopeSql('envelope', true)}
   and not exists(select 1 from control.revocation revoked where revoked.participant_id=member.participant_id
     and revoked.effective_at<=transaction_timestamp() and revoked.target_id in (principal.principal_id,assignment.assignment_id,envelope.authority_envelope_id))
  limit 2`,
    [
      input.participantId,
      input.privacyDomainId,
      input.identitySubjectId,
      input.assignmentId,
      input.capability,
    ],
  );
  return rows.rows;
}

export async function readHumanSimulationRecipient(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    identitySubjectId: string;
  },
) {
  const result = await client.query<{ identitySubjectId: string; principalId: string }>(
    `select member.identity_subject_id::text as "identitySubjectId",principal.principal_id::text as "principalId"
  from control.participant_membership member join control.principal principal
   on principal.participant_id=member.participant_id and principal.principal_id=member.membership_id
  where member.participant_id=$1 and member.identity_subject_id=$3
   and principal.kind='USER' and principal.state='ACTIVE'
   and exists(select 1 from control.privacy_domain d where d.participant_id=member.participant_id
     and d.privacy_domain_id=$2 and d.state='ACTIVE') limit 2`,
    [input.participantId, input.privacyDomainId, input.identitySubjectId],
  );
  return result.rows;
}
