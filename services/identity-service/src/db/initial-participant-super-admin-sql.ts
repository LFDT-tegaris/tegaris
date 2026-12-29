import {
  participantAdministrationModel,
  participantSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';

/** Candidate selector only. Identity must verify the signed grant and root before use. */
export const initialParticipantSuperAdminSelectionSql = `(assignment.principal_id=$5
  and assignment.authority_group_id is null and assignment.onward_delegation_depth=0
  and assignment.bootstrap_mandate_id is not null and exists (
    select 1 from control.participant_bootstrap_custody custody
    join control.participant_administration_root root on root.participant_id=custody.participant_id
      and root.mandate_id=custody.mandate_id and root.privacy_domain_id=$2::uuid
    join control.authority_envelope initial_envelope on initial_envelope.participant_id=assignment.participant_id
      and initial_envelope.authority_envelope_id=assignment.authority_envelope_id
      and initial_envelope.principal_id=$5 and initial_envelope.bootstrap_mandate_id=custody.mandate_id
    join control.session initial_session on initial_session.participant_id=assignment.participant_id
      and initial_session.principal_id=$5 and initial_session.session_id=$6
      and initial_session.state='ACTIVE' and initial_session.context_mode='PARTICIPANT'
      and initial_session.privacy_domain_id=$2::uuid
    where custody.participant_id=$1 and custody.mandate_id=assignment.bootstrap_mandate_id
      and custody.state='ACCEPTED'
      and root.document->>'administratorClass'='${participantSuperAdminAuthority}'
      and root.document->>'administrationModel'='${participantAdministrationModel}'
  ))`;

export function initialParticipantSuperAdminTargetSql(target: '$4' | '$11'): string {
  return `(${initialParticipantSuperAdminSelectionSql} and ${target}::text ~
    '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')`;
}
