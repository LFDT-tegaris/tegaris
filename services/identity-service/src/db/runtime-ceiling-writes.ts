import type { PoolClient } from 'pg';
import type { RuntimeCeilingRow } from './runtime-ceiling-reads.js';
export function insertRuntimeCeiling(client: PoolClient, row: RuntimeCeilingRow) {
  return client.query(
    `insert into control.platform_runtime_ceiling
   (ceiling_id,participant_id,privacy_domain_id,platform_context_id,platform_epoch,platform_digest,
    target_participant_id,target_privacy_domain_id,scope_cbor,admission_cbor,admission_digest,operation_id,valid_from,valid_until,predecessor_id)
   values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
    [
      row.ceilingId,
      row.participantId,
      row.privacyDomainId,
      row.platformContextId,
      row.platformEpoch,
      row.platformDigest,
      row.targetParticipantId,
      row.targetPrivacyDomainId,
      row.scopeCbor,
      row.admissionCbor,
      row.admissionDigest,
      row.operationId,
      row.validFrom,
      row.validUntil,
      row.predecessorId ?? null,
    ],
  );
}
