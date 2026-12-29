import { moduleInventoryLimit } from '../domain/module-release-limits.js';
import type { PoolClient } from 'pg';
import { ConfigurationRepositoryError } from '../../../control-api/src/configuration/persistence/types.js';
import type { PublicApprovalScope } from './public-approval-store.js';
const unavailable = (): never => {
  throw new ConfigurationRepositoryError('PC-INTEGRATION-5001');
};

export interface ModuleListProvenance {
  id: string;
  operation: string;
  operationId: string;
  profileDigest: Buffer;
  afterPreimage: Buffer;
  receiptDigest: Buffer;
  anchorId: string;
  anchorRevision: string;
  membersCbor: Buffer | null;
  membersDigest: Buffer | null;
  preservationDigest: Buffer | null;
  comparisonDigest: Buffer | null;
  sourceDigest: Buffer | null;
  successorDigest: Buffer | null;
}
export async function readModuleListProvenance(
  client: PoolClient,
  scope: Pick<PublicApprovalScope, 'participantId' | 'privacyDomainId'>,
  rows: readonly { readonly id: string }[],
) {
  if (rows.length > moduleInventoryLimit) return unavailable();
  if (rows.length === 0) return [];
  const result = await client.query<ModuleListProvenance>(
    `with candidates as materialized (
      select a.*,i.module_installation_id current_installation_id,i.state current_state,
        i.lifecycle_operation_id current_lifecycle_operation_id,
        i.lifecycle_evaluation_digest current_lifecycle_evaluation_digest
      from control.module_installation i join control.audit_occurrence a
        on a.participant_id=i.participant_id and a.privacy_domain_id=i.privacy_domain_id
        and a.aggregate_type='module-registration' and
         (a.catalog_operation_id='MOD-OP-UPGRADE' and a.operation_id=i.lifecycle_operation_id or
          a.catalog_operation_id<>'MOD-OP-UPGRADE' and a.aggregate_id=i.module_installation_id and a.after_revision=i.aggregate_version)
      where i.participant_id=$1 and i.privacy_domain_id=$2
        and i.module_installation_id=any($3::uuid[])
    ), decoded as materialized (
      select receipt_id,openpc.business_cbor(receipt_cbor) receipt
      from (select distinct receipt_id,receipt_cbor from candidates) selected_receipts
    )
    select a.current_installation_id::text id,a.catalog_operation_id operation,
    a.operation_id::text as "operationId",a.profile_digest as "profileDigest",
    a.after_state_preimage as "afterPreimage",a.receipt_digest as "receiptDigest",
    a.aggregate_id::text as "anchorId",a.after_revision::text as "anchorRevision",
    t.members_cbor as "membersCbor",t.members_digest as "membersDigest",t.preservation_digest as "preservationDigest",
    t.comparison_digest as "comparisonDigest",t.source_digest as "sourceDigest",t.successor_digest as "successorDigest"
    from candidates a join decoded d on d.receipt_id=a.receipt_id
    left join control.module_successor_transition t on t.participant_id=a.participant_id
      and t.privacy_domain_id=a.privacy_domain_id and t.operation_id=a.operation_id
    join control.evidence_record e on e.participant_id=a.participant_id
      and e.privacy_domain_id=a.privacy_domain_id and e.receipt_id=a.receipt_id
    where a.participant_id=$1 and a.privacy_domain_id=$2 and a.after_existence=1
      and a.receipt_digest=sha256(a.receipt_cbor) and e.receipt_digest=a.receipt_digest
      and e.recorded_at_ns=a.recorded_at_ns
      and a.after_state_digest=sha256(a.after_state_preimage)
      and d.receipt->'4'=openpc.business_bytes(a.profile_digest)
      and d.receipt->'6'=openpc.business_uuid(a.participant_id)
      and d.receipt->'7'=openpc.business_uuid(a.privacy_domain_id)
      and d.receipt->'8'=openpc.business_uuid(a.operation_id)
      and d.receipt->>'10'=a.catalog_operation_id
      and d.receipt->>'11'=a.aggregate_type
      and d.receipt->'12'=openpc.business_uuid(a.aggregate_id)
      and d.receipt->'19'=jsonb_build_object('0',1,'1',a.after_revision,'2',openpc.business_bytes(a.after_state_digest))
      and exists(select 1 from control.outbox_event event where event.participant_id=a.participant_id
        and event.privacy_domain_id=a.privacy_domain_id and event.receipt_id=a.receipt_id
        and event.aggregate_type=a.aggregate_type and event.aggregate_id=a.aggregate_id
        and event.proof_kind='BUSINESS_RECEIPT_REFERENCE' and event.event_type='io.openpc.control.command.committed.v1'
        and event.payload_digest=sha256(event.payload_cbor))
      and (a.current_state='ADMITTED' and a.catalog_operation_id='MOD-OP-REGISTER' or
        a.current_lifecycle_operation_id=a.operation_id and a.catalog_operation_id in ('MOD-OP-INSTALL','MOD-OP-ENABLE','MOD-OP-DISABLE','MOD-OP-UPGRADE'))
      and (a.current_state='ADMITTED' or exists(select 1 from control.module_lifecycle_evaluation evaluation
        where evaluation.participant_id=a.participant_id and evaluation.privacy_domain_id=a.privacy_domain_id
          and evaluation.module_installation_id=a.aggregate_id and evaluation.operation_id=a.current_lifecycle_operation_id
          and evaluation.revision=a.after_revision and evaluation.result_digest=a.current_lifecycle_evaluation_digest
          and evaluation.result_digest=sha256(evaluation.result_cbor)))
      and exists(select 1 from control.idempotency_record idempotency where idempotency.participant_id=a.participant_id
        and idempotency.privacy_domain_id=a.privacy_domain_id and idempotency.operation_id=a.operation_id
        and idempotency.terminal_state='COMMITTED' and idempotency.result_digest is not null and idempotency.result_payload is not null)
    order by a.current_installation_id,a.receipt_id limit $4`,
    [
      scope.participantId,
      scope.privacyDomainId,
      rows.map((row) => row.id),
      moduleInventoryLimit + 1,
    ],
  );
  if (
    result.rows.length !== rows.length ||
    new Set(result.rows.map((row) => row.id)).size !== rows.length
  )
    return unavailable();
  return result.rows;
}
