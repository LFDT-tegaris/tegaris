import type { PoolClient } from 'pg';
import { ConfigurationRepositoryError } from '../persistence/types.js';
import type { AllocatedSourceVersion } from './source-metadata-contract.js';

export interface AllocationCeiling {
  readonly allocationId: string | null;
  readonly revision: string | null;
  readonly state: string | null;
  readonly methods: readonly string[] | null;
  readonly events: readonly string[] | null;
  readonly sourceActive: boolean;
  readonly sourceVersion?: AllocatedSourceVersion | null;
}
export interface AllocationBindingScope {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly runtimeBindingId: string;
}

export async function lockAllocationScope(
  client: PoolClient,
  participant: string,
  privacy: string,
  shared = false,
) {
  await client.query(
    shared
      ? `select pg_advisory_xact_lock_shared(hashtextextended('openpc-contract-allocation:'||$1::text||':'||$2::text,0))`
      : `select pg_advisory_xact_lock(hashtextextended('openpc-contract-allocation:'||$1::text||':'||$2::text,0))`,
    [participant, privacy],
  );
}

/** The immutable projection resolves one exact, current Platform allocation. */
export async function readAllocationCeiling(
  client: PoolClient,
  scope: AllocationBindingScope,
  includeSourceMetadata = false,
): Promise<AllocationCeiling | null> {
  const selected = await client.query<AllocationCeiling>(
    `select projection.allocation_id::text as "allocationId",allocation.revision::text,
       allocation.state,allocation.method_signatures as methods,allocation.event_signatures as events,
       openpc.platform_allocation_source_active(projection.runtime_binding_id) as "sourceActive"
       ${includeSourceMetadata ? ',openpc.platform_allocation_source_metadata(projection.runtime_binding_id) as "sourceVersion"' : ''}
     from control.platform_contract_projection projection
     left join control.platform_contract_allocation allocation
       on allocation.allocation_id=projection.allocation_id
       and allocation.platform_context_id=projection.platform_context_id
       and allocation.recipient_participant_id=projection.recipient_participant_id
       and allocation.recipient_privacy_domain_id=projection.recipient_privacy_domain_id
     where projection.recipient_participant_id=$1 and projection.recipient_privacy_domain_id=$2
       and projection.runtime_binding_id=$3`,
    [scope.participantId, scope.privacyDomainId, scope.runtimeBindingId],
  );
  if ((selected.rowCount ?? 0) > 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
  if (selected.rows[0]) return selected.rows[0];
  return selected.rows[0] ?? null;
}

export function allocationAvailability(ceiling: AllocationCeiling | null) {
  if (!ceiling) return 'UNALLOCATED' as const;
  if (ceiling.state === 'REVOKED') return 'REVOKED' as const;
  if (ceiling.state !== 'ACTIVE') return 'UNAVAILABLE' as const;
  return ceiling.sourceActive === false ? ('SOURCE_UNAVAILABLE' as const) : ('AVAILABLE' as const);
}

export function allocationAllows(
  ceiling: AllocationCeiling | null,
  kind: 'METHOD' | 'EVENT',
  signature: string,
): boolean {
  return (
    ceiling !== null &&
    ceiling.state === 'ACTIVE' &&
    ceiling.sourceActive &&
    (kind === 'METHOD' ? ceiling.methods : ceiling.events)?.includes(signature) === true
  );
}

export async function assertActiveAllocation(client: PoolClient, scope: AllocationBindingScope) {
  await lockAllocationScope(client, scope.participantId, scope.privacyDomainId, true);
  if (allocationAvailability(await readAllocationCeiling(client, scope)) !== 'AVAILABLE')
    throw new ConfigurationRepositoryError('PC-FACT-4001');
}

export async function assertAllocatedSignature(
  client: PoolClient,
  scope: AllocationBindingScope,
  kind: 'METHOD' | 'EVENT',
  signature: string,
) {
  await lockAllocationScope(client, scope.participantId, scope.privacyDomainId, true);
  if (!allocationAllows(await readAllocationCeiling(client, scope), kind, signature))
    throw new ConfigurationRepositoryError('PC-FACT-4001');
}
