import type { PoolClient } from 'pg';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';
import type { RoleDefinition } from '../domain/role-lifecycle.js';

export async function insertAuthorityRole<Row extends import('pg').QueryResultRow>(
  client: PoolClient,
  principalId: string,
  value: RoleDefinition,
) {
  const result = await client.query<Row>(
    `insert into control.authority_role
    (authority_role_id,participant_id,role_id,display_name,action_intent_ids,permission_operation_ids,
      created_by_principal_id,role_class,runtime_capability_ids)
    values($1,$2,$3,$4,$5,$6,$7,$8,$9) returning *`,
    [
      value.id,
      value.participantId,
      value.roleId,
      value.displayName,
      value.actionIntentIds,
      value.permissionOperationIds ?? [],
      principalId,
      value.roleClass ?? authorityRoleClasses.administrative,
      value.runtimeCapabilityIds ?? [],
    ],
  );
  return result.rows[0];
}
