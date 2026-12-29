import type { PoolClient } from 'pg';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';

const maxProtectedEnvelopeSubjects = 16_384;

/** The verified bootstrap records are the current Platform-owned appointments.
 * They identify protected administrators; they do not grant any permission. */
export async function isProtectedAdministrator(
  client: PoolClient,
  participantId: string,
  principalId: string,
): Promise<boolean> {
  const result = await client.query<{ protected: boolean }>(
    `select exists (
       select 1 from control.participant_bootstrap_invitee invitee
       join control.participant_bootstrap_custody custody
         on custody.participant_id=invitee.participant_id and custody.mandate_id=invitee.mandate_id
       where invitee.participant_id=$1 and invitee.membership_id=$2
         and invitee.state='ACTIVE' and custody.state='ACCEPTED'
     ) or exists (
       select 1 from control.platform_initial_operator operator
       join control.platform_initial_installation installation
         on installation.installation_id=operator.installation_id
          and installation.participant_id=operator.participant_id
       where operator.participant_id=$1 and operator.principal_id=$2
         and operator.state='ENROLLED' and installation.state='ACTIVE'
     ) as protected`,
    [participantId, principalId],
  );
  return result.rows[0]?.protected === true;
}

/** Bootstrap roles are part of the approved appointment, not ordinary roles. */
export async function isProtectedAdministratorRole(
  client: PoolClient,
  participantId: string,
  roleId: string,
): Promise<boolean> {
  const result = await client.query<{ protected: boolean }>(
    `select exists (select 1 from control.authority_role
       where participant_id=$1 and (authority_role_id::text=$2 or role_id=$2)
         and bootstrap_mandate_id is not null) as protected`,
    [participantId, roleId],
  );
  if (result.rows[0]?.protected === true) return true;
  // A separately governed runtime role never carries the administrator's
  // appointment. Sharing it with an administrator must not protect every user
  // of that role from ordinary lifecycle operations.
  const assignments = await client.query<{ principal_id: string }>(
    `select a.principal_id from control.assignment a
     join control.authority_role r on r.participant_id=a.participant_id and r.role_id=a.role_id
     where r.participant_id=$1 and (r.authority_role_id::text=$2 or r.role_id=$2)
       and r.role_class<>$3 and a.state in ('ACTIVE','SUSPENDED')`,
    [participantId, roleId, authorityRoleClasses.runtime],
  );
  for (const assignment of assignments.rows) {
    if (await isProtectedAdministrator(client, participantId, assignment.principal_id)) return true;
  }
  return false;
}

/** Shared envelopes can also carry a protected administrator's assignment. */
export async function isProtectedAdministratorEnvelope(
  client: PoolClient,
  participantId: string,
  envelopeId: string,
): Promise<boolean> {
  const subjects = await client.query<{ principal_id: string }>(
    `select principal_id from control.authority_envelope
       where participant_id=$1 and authority_envelope_id=$2 and principal_id is not null
     union
     select a.principal_id from control.assignment a
       left join control.authority_role r on r.participant_id=a.participant_id and r.role_id=a.role_id
       where a.participant_id=$1 and a.authority_envelope_id=$2
       and r.role_class is distinct from $4 and a.state in ('ACTIVE','SUSPENDED') limit $3`,
    [participantId, envelopeId, maxProtectedEnvelopeSubjects + 1, authorityRoleClasses.runtime],
  );
  if (subjects.rows.length > maxProtectedEnvelopeSubjects) return true;
  for (const subject of subjects.rows) {
    if (await isProtectedAdministrator(client, participantId, subject.principal_id)) return true;
  }
  return false;
}
