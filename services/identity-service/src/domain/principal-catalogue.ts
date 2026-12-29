import type { PoolClient } from 'pg';
import { authorityReadPaths } from '../db/authority-read-paths.js';
import { IdentityKernelError } from './identity-errors.js';
import type { PrincipalRecord } from './principal-lifecycle.js';

export interface PrincipalCatalogueQuery {
  readonly search: string;
  readonly state: PrincipalRecord['state'] | 'ALL';
  readonly kind: PrincipalRecord['kind'] | 'ALL';
  readonly after?: string;
  readonly limit?: number;
}

/** Internal candidate discovery. Public disclosure still requires each principal's live read fence. */
export async function principalCatalogueCandidates(
  client: PoolClient,
  participantId: string,
  principalId: string,
  privacyDomainId: string,
  sessionId: string,
  query: PrincipalCatalogueQuery,
) {
  const ids: string[] = [];
  const limit = query.limit ?? 25;
  const chunkSize = Math.max(50, limit * 2);
  let after = query.after;
  let observedAt = new Date().toISOString();
  let examined = 0;
  for (;;) {
    const result = await client.query<{ id: string; observed_at: Date }>(
      `select principal_id::text id,statement_timestamp() observed_at from control.principal
     where participant_id=$1 and state in ('PROVISIONED','ACTIVE','SUSPENDED','REVOKED','OFFBOARDED')
       and ($2='ALL' or state::text=$2) and ($3='ALL' or kind::text=$3)
       and (strpos(lower(display_label),lower($4))>0 or strpos(principal_id::text,lower($4))>0)
       and ($5::uuid is null or principal_id>$5::uuid)
     order by principal_id limit $6`,
      [
        participantId,
        query.state,
        query.kind,
        query.search,
        after ?? null,
        Math.min(chunkSize, 16384 - examined) + 1,
      ],
    );
    if (examined === 0) observedAt = result.rows[0]?.observed_at.toISOString() ?? observedAt;
    const rows = result.rows.slice(0, Math.min(chunkSize, 16384 - examined));
    if (rows.length === 0) {
      if (result.rows.length) throw new IdentityKernelError('PC-IDENTITY-1004');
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
      sessionId,
    );
    const visibleCandidates = new Set(paths.rows.map((path) => path.resource_id));
    for (const row of rows) {
      if (visibleCandidates.has(row.id)) ids.push(row.id);
      if (ids.length > limit) return { ids, observedAt };
    }
    examined += rows.length;
    if (result.rows.length <= rows.length) return { ids, observedAt };
    if (examined >= 16384) throw new IdentityKernelError('PC-IDENTITY-1004');
    after = rows.at(-1)!.id;
  }
}
