/** Historical owner relationships shared by custody admission and readback.
 * Never selects current/latest state or treats installation as serving authority. */
import type { PoolClient } from 'pg';
import type { EvidenceScope } from './segment.js';
import { EvidenceCustodyError } from './segment.js';
import type { RpcProvenance } from './rpc-provenance-contract.js';
import { sha256 } from '../configuration/digest.js';

export const rpcActivationCustodySql = `with original as (
 select o.* from control.runtime_activation_observation o
 join control.configuration_work w on w.configuration_work_id=o.configuration_work_id
  and w.participant_id=o.participant_id and w.privacy_domain_id=o.privacy_domain_id
  and w.runtime_target_id=o.runtime_target_id
  and w.runtime_configuration_generation_id=o.runtime_configuration_generation_id
  and w.operation_id=o.operation_id and w.execution_attempt_id=o.execution_attempt_id
  and w.generation_digest=o.generation_digest and w.state='COMPLETED'
 where o.participant_id=$1 and o.privacy_domain_id=$2 and o.runtime_target_id=$3
), custody as (
 select o.capsule_digest,o.activation_receipt->>'activationReceiptCoseHex' signed_bytes,
  o.operation_id,o.execution_attempt_id,o.configuration_work_id,
  o.runtime_configuration_generation_id,o.generation_digest,
  null::uuid refresh_id,null::text base_capsule_digest,
  null::text generation,null::text predecessor_digest,null::text xds_version_digest,
  null::bytea signed_capsule,null::bytea activation_token,null::bytea lineage_cbor,null::bytea refresh_receipt
 from original o where o.capsule_digest=any($4::text[])
 union all
 select r.capsule_digest,o.activation_receipt->>'activationReceiptCoseHex',
  o.operation_id,o.execution_attempt_id,o.configuration_work_id,
  o.runtime_configuration_generation_id,o.generation_digest,
  r.runtime_data_refresh_id,o.capsule_digest,r.capsule_generation::text,
  r.predecessor_digest,r.xds_version_digest,r.signed_capsule,r.activation_token,r.lineage_cbor,r.activation_receipt
 from control.runtime_data_refresh_observation r join original o
  on o.configuration_work_id=r.original_work_id
  and o.participant_id=r.participant_id and o.privacy_domain_id=r.privacy_domain_id
  and o.runtime_target_id=r.runtime_target_id
  and o.capsule_digest='sha256:'||(r.source_proof->'source'->>'capsule_digest')
 where r.participant_id=$1 and r.privacy_domain_id=$2 and r.runtime_target_id=$3
  and r.capsule_digest=any($4::text[])
)
`;

export type RpcActivationCustody = {
  capsule_digest: string;
  signed_bytes: string;
  operation_id: string;
  execution_attempt_id: string;
  configuration_work_id: string;
  runtime_configuration_generation_id: string;
  generation_digest: string;
  refresh_id: string | null;
  base_capsule_digest: string | null;
  generation: string | null;
  predecessor_digest: string | null;
  xds_version_digest: string | null;
  signed_capsule: Buffer | null;
  activation_token: Buffer | null;
  lineage_cbor: Buffer | null;
  refresh_receipt: Buffer | null;
};

export async function readRpcActivationCustody(
  client: PoolClient,
  scope: Pick<EvidenceScope, 'participantId' | 'privacyDomainId'>,
  target: string,
  capsules: readonly string[],
) {
  if (capsules.length < 1 || capsules.length > 8 || new Set(capsules).size !== capsules.length)
    throw new EvidenceCustodyError('INTEGRITY');
  const result = await client.query<RpcActivationCustody>(
    `${rpcActivationCustodySql}
    select * from custody order by capsule_digest`,
    [scope.participantId, scope.privacyDomainId, target, capsules],
  );
  if (
    result.rowCount !== capsules.length ||
    new Set(result.rows.map((row) => row.capsule_digest)).size !== capsules.length
  )
    throw new EvidenceCustodyError('INTEGRITY');
  return result.rows;
}

export async function verifyRpcActivationBinding(
  client: PoolClient,
  scope: Pick<EvidenceScope, 'participantId' | 'privacyDomainId'>,
  projection: RpcProvenance,
) {
  // Readback needs only immutable identity and receipt digests, not large
  // capsule/lineage payloads. The worker verified signatures at custody.
  const result = await client.query<
    Omit<
      RpcActivationCustody,
      'signed_capsule' | 'activation_token' | 'lineage_cbor' | 'refresh_receipt' | 'signed_bytes'
    > & { receipt_digest: string }
  >(
    `${rpcActivationCustodySql} select capsule_digest,operation_id,execution_attempt_id,
     configuration_work_id,runtime_configuration_generation_id,generation_digest,
     refresh_id,base_capsule_digest,
     'sha256:'||encode(sha256(decode(signed_bytes,'hex')),'hex') receipt_digest
     from custody`,
    [
      scope.participantId,
      scope.privacyDomainId,
      projection.targetRuntimeId,
      [projection.capsuleDigest],
    ],
  );
  const row = result.rows[0];
  const binding = projection.activation;
  if (
    result.rowCount !== 1 ||
    !row ||
    row.operation_id !== binding.operationId ||
    row.execution_attempt_id !== binding.attemptId ||
    row.configuration_work_id !== binding.configurationWorkId ||
    row.runtime_configuration_generation_id !== binding.generationId ||
    row.generation_digest !== binding.generationDigest ||
    row.receipt_digest !== binding.receiptDigest
  )
    throw new EvidenceCustodyError('INTEGRITY');
}

export function rpcActivationProjection(row: RpcActivationCustody) {
  if (!/^(?:[0-9a-f]{2})+$/u.test(row.signed_bytes)) throw new EvidenceCustodyError('INTEGRITY');
  return {
    operationId: row.operation_id,
    attemptId: row.execution_attempt_id,
    configurationWorkId: row.configuration_work_id,
    generationId: row.runtime_configuration_generation_id,
    generationDigest: row.generation_digest,
    receiptDigest: sha256(Buffer.from(row.signed_bytes, 'hex')),
  };
}
