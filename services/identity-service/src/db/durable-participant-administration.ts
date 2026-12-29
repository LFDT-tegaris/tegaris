/** Reconstruct a previously authorized direct grant after its session ends.
 * Callers separately verify its signed envelope, root and committed evidence. */
export function durableParticipantAdministrationSql(
  resources: 'a.resource_ids' | 'e.resource_ids',
) {
  return `(
    ('urn:openpc:participant:'||$1::text||':administration')=any(${resources})
    and $7 ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    and (exists (
      select 1 from control.authority_envelope bootstrap
      join control.participant_bootstrap_custody custody
        on custody.participant_id=bootstrap.participant_id and custody.mandate_id=bootstrap.bootstrap_mandate_id
      join control.participant_bootstrap_invitee invitee
        on invitee.participant_id=custody.participant_id and invitee.mandate_id=custody.mandate_id
      where bootstrap.participant_id=$1 and bootstrap.authority_envelope_id=$4
        and bootstrap.representation='LEGACY' and bootstrap.principal_id=$10
        and ${resources}<@bootstrap.resource_ids and $5=any(bootstrap.action_intent_ids)
        and cardinality(bootstrap.runtime_capability_ids)=0 and bootstrap.onward_delegation_depth=0
        and custody.state='ACCEPTED' and invitee.state='ACTIVE' and invitee.membership_id=$10
    ) or exists (
      select 1 from control.authority_envelope scoped
      join control.assignment assignment on assignment.participant_id=scoped.participant_id
        and assignment.authority_envelope_id=scoped.authority_envelope_id
        and assignment.assignment_id=$2 and assignment.principal_id=$10 and assignment.state='ACTIVE'
      join control.authority_role role on role.participant_id=assignment.participant_id
        and role.role_id=assignment.role_id and role.state='ACTIVE'
      where scoped.participant_id=$1 and scoped.authority_envelope_id=$4
        and scoped.representation='LEGACY' and scoped.principal_id=$10 and scoped.bootstrap_mandate_id is null
        and ${resources}<@scoped.resource_ids and $5=any(scoped.action_intent_ids)
        and cardinality(scoped.runtime_capability_ids)=0 and scoped.onward_delegation_depth=0
        and (exists (select 1 from control.participant_role_grant origin
          where origin.participant_id=$1 and origin.envelope_id=$4 and origin.assignment_id=$2
            and origin.membership_id=$10 and origin.document->>'schemaVersion'='2')
          or exists (select 1 from control.participant_role_assignment_authority origin
          where origin.participant_id=$1 and origin.envelope_id=$4 and origin.assignment_id=$2
            and origin.membership_id=$10 and origin.document->>'schemaVersion'='2'))
    ))
  )`;
}
