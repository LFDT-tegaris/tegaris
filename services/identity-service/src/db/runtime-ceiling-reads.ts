import type { PoolClient } from 'pg';
import { runtimeCeilingOperation } from '../../../../packages/security-kernel/src/runtime-ceiling-operation.js';
export interface RuntimeCeilingRow {
  ceilingId: string;
  participantId: string;
  privacyDomainId: string;
  platformContextId: string;
  platformEpoch: string;
  platformDigest: Buffer;
  targetParticipantId: string;
  targetPrivacyDomainId: string;
  predecessorId?: string | null;
  scopeCbor: Buffer;
  admissionCbor: Buffer;
  admissionDigest: Buffer;
  operationId: string;
  validFrom: string;
  validUntil: string;
}
const columns = `ceiling_id::text as "ceilingId",participant_id::text as "participantId",privacy_domain_id::text as "privacyDomainId",
 platform_context_id::text as "platformContextId",platform_epoch as "platformEpoch",platform_digest as "platformDigest",
 target_participant_id::text as "targetParticipantId",target_privacy_domain_id::text as "targetPrivacyDomainId",
 predecessor_id::text as "predecessorId",scope_cbor as "scopeCbor",admission_cbor as "admissionCbor",admission_digest as "admissionDigest",operation_id::text as "operationId",
 valid_from::text as "validFrom",valid_until::text as "validUntil"`;
export async function selectRuntimeCeiling(
  client: PoolClient,
  input: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly ceilingId: string;
  },
) {
  const result = await client.query<RuntimeCeilingRow>(
    `select ${columns} from control.platform_runtime_ceiling
   where participant_id=$1 and privacy_domain_id=$2 and ceiling_id=$3`,
    [input.participantId, input.privacyDomainId, input.ceilingId],
  );
  return result.rows[0];
}
export async function selectCurrentRuntimeCeiling(
  client: PoolClient,
  input: {
    readonly platformContextId: string;
    readonly platformEpoch: string;
    readonly targetParticipantId: string;
    readonly targetPrivacyDomainId: string;
  },
) {
  const result = await client.query<RuntimeCeilingRow>(
    `select ${columns} from control.platform_runtime_ceiling
   where platform_context_id=$1 and platform_epoch=$2 and target_participant_id=$3 and target_privacy_domain_id=$4
    and valid_from<=clock_timestamp() and valid_until>clock_timestamp()
    and openpc.runtime_ceiling_head(ceiling_id,admission_digest,platform_context_id,target_participant_id,target_privacy_domain_id)`,
    [
      input.platformContextId,
      input.platformEpoch,
      input.targetParticipantId,
      input.targetPrivacyDomainId,
    ],
  );
  return result.rowCount === 1 ? result.rows[0] : undefined;
}
/** Used only to select the real Platform administrator READ path. */
export async function runtimeCeilingReadTarget(
  client: PoolClient,
  input: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly resourceId: string;
  },
) {
  const result = await client.query(
    `select 1 from control.platform_runtime_ceiling
   where participant_id=$1 and privacy_domain_id=$2 and ceiling_id=$3
   union all select 1 from control.platform_context p join control.participant owner on owner.participant_id=p.owner_participant_id
    where p.owner_participant_id=$1 and owner.root_privacy_domain_id=$2 and p.platform_context_id=$3 and p.state='ACTIVE'`,
    [input.participantId, input.privacyDomainId, input.resourceId],
  );
  return result.rowCount === 1;
}

/** Retained status of an actual committed ceiling; never an arbitrary operation. */
export async function runtimeCeilingOperationReadTarget(
  client: PoolClient,
  input: { participantId: string; privacyDomainId: string; resourceId: string },
) {
  const result = await client.query(
    `select 1 from control.platform_runtime_ceiling ceiling
     join control.idempotency_record record using(participant_id,privacy_domain_id,operation_id)
     join control.audit_occurrence receipt using(participant_id,privacy_domain_id,operation_id)
     where ceiling.participant_id=$1 and ceiling.privacy_domain_id=$2 and ceiling.operation_id=$3
      and record.terminal_state='COMMITTED'
      and record.catalog_operation_id=$4 and receipt.catalog_operation_id=$4
      and receipt.aggregate_type='runtime-ceiling' and receipt.aggregate_id=ceiling.ceiling_id`,
    [
      input.participantId,
      input.privacyDomainId,
      input.resourceId,
      runtimeCeilingOperation.catalogOperationId,
    ],
  );
  return result.rowCount === 1;
}
export async function assertRuntimeCeilingTarget(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
) {
  const result = await client.query(
    `select 1 from control.participant p join control.privacy_domain d using(participant_id)
   where p.participant_id=$1 and d.privacy_domain_id=$2 and p.state='ACTIVE' and d.state='ACTIVE'
    and not exists(select 1 from control.platform_context c where c.owner_participant_id=p.participant_id)`,
    [participantId, privacyDomainId],
  );
  return result.rowCount === 1;
}
export async function runtimeAdmissionClock(client: PoolClient) {
  const result = await client.query<{
    milliseconds: string;
    operationId: string;
  }>(`select floor(extract(epoch from clock_timestamp())*1000)::text milliseconds,
    openpc.current_operation_id()::text as "operationId"`);
  return result.rows[0]!;
}
