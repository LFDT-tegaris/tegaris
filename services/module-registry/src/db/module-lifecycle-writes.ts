import type { PoolClient } from 'pg';

export function insertModuleLifecycleEvaluation(
  client: PoolClient,
  input: {
    readonly operationId: string;
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly moduleInstallationId: string;
    readonly revision: string;
    readonly inputCbor: Buffer;
    readonly resultCbor: Buffer;
    readonly resultDigest: Buffer;
  },
) {
  return client.query(
    `insert into control.module_lifecycle_evaluation
      (operation_id,participant_id,privacy_domain_id,module_installation_id,revision,input_cbor,result_cbor,result_digest)
     values($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      input.operationId,
      input.participantId,
      input.privacyDomainId,
      input.moduleInstallationId,
      input.revision,
      input.inputCbor,
      input.resultCbor,
      input.resultDigest,
    ],
  );
}
