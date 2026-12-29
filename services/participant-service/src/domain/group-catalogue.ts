import type { PoolClient } from 'pg';
import { authorityReadPaths } from '../../../identity-service/src/db/authority-read-paths.js';
import { ParticipantKernelError } from './participant-errors.js';

export interface GroupCatalogueQuery {
  readonly search: string;
  readonly state: 'ALL' | 'ACTIVE' | 'RETIRED';
  readonly after?: string;
  readonly limit?: number;
}

export interface GroupCatalogueCandidates {
  readonly ids: readonly string[];
  readonly observedAt: string;
}

/** Internal discovery only. The transport still reads every selected group through its owner. */
export async function groupCatalogueCandidates(
  client: PoolClient,
  participantId: string,
  principalId: string,
  privacyDomainId: string,
  query: GroupCatalogueQuery,
): Promise<GroupCatalogueCandidates> {
  const ids: string[] = [];
  const limit = query.limit ?? 25;
  const chunkSize = Math.max(50, limit * 2);
  let after = query.after;
  let observedAt = new Date().toISOString();
  let examined = 0;
  for (;;) {
    const result = await client.query<{ id: string; observed_at: Date }>(
      `select authority_group_id::text id,statement_timestamp() observed_at
       from control.authority_group where participant_id=$1
         and ($2='ALL' or state::text=$2)
         and strpos(lower(group_name),lower($3))>0
         and ($4::uuid is null or authority_group_id>$4::uuid)
       order by authority_group_id limit $5`,
      [
        participantId,
        query.state,
        query.search,
        after ?? null,
        Math.min(chunkSize, 16384 - examined) + 1,
      ],
    );
    if (examined === 0) observedAt = result.rows[0]?.observed_at.toISOString() ?? observedAt;
    const rows = result.rows.slice(0, Math.min(chunkSize, 16384 - examined));
    if (rows.length === 0) {
      if (result.rows.length) throw new ParticipantKernelError('PC-IDENTITY-1004');
      return { ids, observedAt };
    }
    const paths = await authorityReadPaths(
      client,
      participantId,
      principalId,
      privacyDomainId,
      'ACT-PARTICIPANTS_READ_RESOURCE-V1',
      rows.map((row) => row.id),
      'LOW',
    );
    const counts = new Map<string, number>();
    for (const path of paths.rows)
      counts.set(path.resource_id, (counts.get(path.resource_id) ?? 0) + 1);
    if ([...counts.values()].some((count) => count > 1))
      throw new ParticipantKernelError('PC-IDENTITY-1002');
    for (const row of rows) {
      if (counts.get(row.id) === 1) ids.push(row.id);
      if (ids.length > limit) return { ids, observedAt };
    }
    examined += rows.length;
    if (result.rows.length <= rows.length) return { ids, observedAt };
    if (examined >= 16384) throw new ParticipantKernelError('PC-IDENTITY-1004');
    after = rows.at(-1)!.id;
  }
}
