import type { PoolClient } from 'pg';
import type { ReadContext } from '../persistence/scoped-read.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';

/** Minimal labels for allocations already readable in the fenced Root catalogue.
 * Derive destinations from those stored allocations, never from caller-supplied
 * tenant selectors. This does not expose Participant administration or bindings.
 * The enclosing read owner revalidates authority before releasing the response. */
export async function readAllocationRecipientNames(
  client: PoolClient,
  context: ReadContext,
  platformContextId: string,
  allocationIds: readonly string[],
) {
  if (allocationIds.length > 50) throw new ConfigurationRepositoryError('PC-DATA-6004');
  const names = new Map<
    string,
    { participantName: string; privacyDomainName: string; available: boolean }
  >();
  if (!allocationIds.length) return names;
  const destinations = await client.query<{
    allocationId: string;
    participantId: string;
    privacyDomainId: string;
  }>(
    `select allocation_id::text as "allocationId",recipient_participant_id::text as "participantId",
       recipient_privacy_domain_id::text as "privacyDomainId"
     from control.platform_contract_allocation
     where platform_context_id=$1
       and $1::text=current_setting('openpc.platform_catalogue_context_id',true)
       and allocation_id=any($2::uuid[]) order by allocation_id limit 50`,
    [platformContextId, allocationIds],
  );
  const scopes = new Map<string, typeof destinations.rows>();
  for (const row of destinations.rows) {
    const key = row.participantId + ':' + row.privacyDomainId;
    scopes.set(key, [...(scopes.get(key) ?? []), row]);
  }
  for (const rows of scopes.values()) {
    const destination = rows[0]!;
    await client.query(
      `select openpc.set_request_context('PARTICIPANT',$1,$2,current_setting('openpc.operation_id')::uuid,$3,true)`,
      [destination.participantId, destination.privacyDomainId, context.actionIntentId],
    );
    const selected = await client.query<{
      participantName: string;
      privacyDomainName: string;
      available: boolean;
    }>(
      `select participant.display_name as "participantName",privacy.domain_name as "privacyDomainName",
         (participant.state='ACTIVE' and participant.archived_at is null and privacy.state='ACTIVE') available
       from control.participant participant
       join control.privacy_domain privacy on privacy.participant_id=participant.participant_id
       where participant.participant_id=$1 and privacy.privacy_domain_id=$2
         and participant.state='ACTIVE' and participant.archived_at is null and privacy.state='ACTIVE'`,
      [destination.participantId, destination.privacyDomainId],
    );
    if (selected.rowCount === 1 && selected.rows[0])
      for (const row of rows) names.set(row.allocationId, selected.rows[0]);
  }
  if (scopes.size)
    await client.query(
      `select openpc.set_request_context('PARTICIPANT',$1,$2,current_setting('openpc.operation_id')::uuid,$3,true)`,
      [
        context.authorization.participantId,
        context.authorization.privacyDomainId,
        context.actionIntentId,
      ],
    );
  // On any query failure, the owning transaction rolls back before disclosure.
  return names;
}
