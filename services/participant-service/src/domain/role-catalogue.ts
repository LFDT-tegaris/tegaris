import type { PoolClient } from 'pg';
import { authorityReadPaths } from '../../../identity-service/src/db/authority-read-paths.js';
import { ParticipantKernelError } from './participant-errors.js';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';

export interface RoleCatalogueQuery {
  readonly search: string;
  readonly state: 'ALL' | 'ACTIVE' | 'ARCHIVED';
  readonly roleClass?: (typeof authorityRoleClasses)[keyof typeof authorityRoleClasses];
  readonly after?: string;
  readonly limit: number;
}
export interface RoleCatalogueCandidates {
  readonly ids: readonly string[];
  readonly observedAt: string;
  readonly nextAfter: string | null;
}

/** Internal discovery, never a disclosure decision. The transport reads every selected role through its real owner. */
export async function roleCatalogueCandidates(
  client: PoolClient,
  participantId: string,
  principalId: string,
  privacyDomainId: string,
  query: RoleCatalogueQuery,
  sessionId: string,
): Promise<RoleCatalogueCandidates> {
  const chunkSize = Math.max(50, query.limit * 2);
  const maxChunks = 8;
  let after = query.after;
  let observedAt = new Date().toISOString();
  const ids: string[] = [];
  for (let chunk = 0; chunk < maxChunks; chunk++) {
    const result = await client.query<{ id: string; observed_at: Date }>(
      `select authority_role_id::text id,statement_timestamp() observed_at
       from control.authority_role where participant_id=$1
         and ($2='ALL' or state=$2)
         and (strpos(lower(display_name),lower($3))>0
           or strpos(authority_role_id::text,lower($3))>0
           or strpos(lower(role_id),lower($3))>0)
         and ($4::uuid is null or authority_role_id>$4::uuid)
         and ($6::text is null or role_class=$6)
       order by authority_role_id limit $5`,
      [
        participantId,
        query.state,
        query.search,
        after ?? null,
        chunkSize + 1,
        query.roleClass ?? null,
      ],
    );
    observedAt = result.rows[0]?.observed_at.toISOString() ?? observedAt;
    const rows = result.rows.slice(0, chunkSize);
    if (rows.length === 0) return { ids, observedAt, nextAfter: null };
    const paths = await authorityReadPaths(
      client,
      participantId,
      principalId,
      privacyDomainId,
      'ACT-PARTICIPANTS_READ_RESOURCE-V1',
      rows.map((row) => row.id),
      'LOW',
      sessionId,
    );
    const visibleCandidates = new Set(paths.rows.map((path) => path.resource_id));
    for (const row of rows) {
      if (visibleCandidates.has(row.id)) {
        if (ids.length === query.limit) return { ids, observedAt, nextAfter: ids.at(-1)! };
        ids.push(row.id);
      }
    }
    after = rows.at(-1)!.id;
    if (result.rows.length <= chunkSize) return { ids, observedAt, nextAfter: null };
  }
  if (!after) throw new ParticipantKernelError('PC-IDENTITY-1004');
  return { ids, observedAt, nextAfter: after };
}
