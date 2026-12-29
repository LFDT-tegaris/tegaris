import type { PoolClient } from 'pg';
import type { ModuleListProvenance } from './module-provenance-reads.js';
import { ContractError, policyErrors, policyRejectionReasons } from '../domain/errors.js';

/** Exact historical operation custody, separate from current inventory reads.
 * The caller verifies cohort membership and continuity against this receipt. */
export async function readModuleSuccessorHistory(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  operationId: string,
  installationId: string,
): Promise<ModuleListProvenance> {
  const result = await client.query<ModuleListProvenance>(
    `with candidates as materialized (
      select a.* from control.audit_occurrence a
      where a.participant_id=$1 and a.privacy_domain_id=$2 and a.operation_id=$3
        and a.aggregate_type='module-registration' and a.catalog_operation_id='MOD-OP-UPGRADE'
    ), decoded as materialized (
      select receipt_id,openpc.business_cbor(receipt_cbor) receipt
      from (select distinct receipt_id,receipt_cbor from candidates) selected_receipts
    )
    select $4::text id,a.catalog_operation_id operation,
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
      and exists(select 1 from control.module_lifecycle_evaluation evaluation
        where evaluation.participant_id=a.participant_id and evaluation.privacy_domain_id=a.privacy_domain_id
          and evaluation.module_installation_id=a.aggregate_id and evaluation.operation_id=a.operation_id
          and evaluation.revision=a.after_revision and evaluation.result_digest=sha256(evaluation.result_cbor))
      and exists(select 1 from control.idempotency_record idempotency where idempotency.participant_id=a.participant_id
        and idempotency.privacy_domain_id=a.privacy_domain_id and idempotency.operation_id=a.operation_id
        and idempotency.terminal_state='COMMITTED' and idempotency.result_digest is not null and idempotency.result_payload is not null)
    order by a.receipt_id limit 2`,
    [scope.participantId, scope.privacyDomainId, operationId, installationId],
  );
  if (result.rows.length !== 1)
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Historical module successor unavailable',
      policyRejectionReasons.moduleLineageUnavailable,
    );
  return result.rows[0]!;
}
