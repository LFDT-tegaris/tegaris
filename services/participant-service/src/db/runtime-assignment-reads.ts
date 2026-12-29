import type { PoolClient } from 'pg';
import type { RuntimeInvocationCapability } from '../../../../packages/security-kernel/src/runtime-invocation-capabilities.js';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';

export async function readRuntimeAssignmentSubjectRole(
  client: PoolClient,
  input: { participantId: string; principalId: string; roleId: string },
) {
  const result = await client.query<{ capabilityIds: RuntimeInvocationCapability[] }>(
    `select role.runtime_capability_ids as "capabilityIds"
    from control.principal subject join control.authority_role role on role.participant_id=subject.participant_id
    where subject.participant_id=$1 and subject.principal_id=$2 and subject.state='ACTIVE' and subject.kind in ('USER','WORKLOAD')
      and (subject.kind='WORKLOAD' or exists(select 1 from control.participant_membership membership
        where membership.participant_id=subject.participant_id and membership.membership_id=subject.principal_id))
      and role.role_id=$3 and role.state='ACTIVE' and role.role_class=$4`,
    [input.participantId, input.principalId, input.roleId, authorityRoleClasses.runtime],
  );
  return result.rowCount === 1 ? result.rows[0] : undefined;
}

export async function runtimeAssignmentCeilingCurrent(client: PoolClient, envelopeId: string) {
  const result = await client.query<{ current: boolean }>(
    'select openpc.runtime_envelope_ceiling_current($1) as current',
    [envelopeId],
  );
  return result.rows[0]?.current === true;
}
