import type { PoolClient } from 'pg';

export interface ModuleSuccessorMetadata {
  readonly membersDigest: Buffer;
  readonly preservationDigest: Buffer;
  readonly comparisonDigest: Buffer;
  readonly sourceDigest: Buffer;
  readonly successorDigest: Buffer;
}

/** Immutable metadata only; the caller separately verifies current membership. */
export async function readModuleSuccessorMetadata(
  client: PoolClient,
  scope: { readonly participantId: string; readonly privacyDomainId: string },
  operationId: string | null | undefined,
): Promise<ModuleSuccessorMetadata | undefined> {
  if (!operationId) return undefined;
  const result = await client.query<ModuleSuccessorMetadata>(
    `select members_digest as "membersDigest",preservation_digest as "preservationDigest",
       comparison_digest as "comparisonDigest",source_digest as "sourceDigest",successor_digest as "successorDigest"
     from control.module_successor_transition where participant_id=$1 and privacy_domain_id=$2 and operation_id=$3`,
    [scope.participantId, scope.privacyDomainId, operationId],
  );
  return result.rows[0];
}
