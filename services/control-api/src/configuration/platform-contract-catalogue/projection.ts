import type { PoolClient } from 'pg';
import { canonicalJson } from '../digest.js';
import { ConfigurationRepositoryError, type MutationContext } from '../persistence/types.js';

export interface CatalogueProjectionSource {
  readonly binding: Record<string, unknown>;
  readonly logicalName: string;
  readonly displayName: string;
  readonly canonicalAbi: readonly unknown[];
  readonly canonicalAbiBytes: Buffer;
  readonly abiDigest: string;
  readonly provenance: {
    readonly source: string;
    readonly locator: string;
    readonly retrievedAt: string;
    readonly sourceDigest: string;
  };
}

const identityColumns = {
  chainId: 'chain_id',
  networkId: 'network_id',
  genesisDigest: 'genesis_digest',
  contractAddress: 'contract_address',
  codeDigest: 'code_digest',
  proxyAddress: 'proxy_address',
  implementationAddress: 'implementation_address',
  implementationCodeDigest: 'implementation_code_digest',
} as const;
const addressColumns = new Set(['contractAddress', 'proxyAddress', 'implementationAddress']);

/** IDs/provenance may differ; immutable execution identity and exact ABI bytes
 * may not. Scoped ABI labels predate the catalogue and remain original; the
 * immutable mapping supplies their canonical version. Address equality alone
 * never authorizes adoption. */
export function matchesCatalogueProjection(
  source: CatalogueProjectionSource,
  existing: Record<string, unknown>,
): boolean {
  return (
    existing.state === 'BOUND' &&
    existing.abi_digest === source.abiDigest &&
    Buffer.isBuffer(existing.canonical_abi_bytes) &&
    source.canonicalAbiBytes.equals(existing.canonical_abi_bytes) &&
    canonicalJson(source.canonicalAbi) === canonicalJson(existing.canonical_abi) &&
    canonicalJson(source.binding.transactionPolicy ?? null) ===
      canonicalJson(existing.transaction_policy ?? null) &&
    Object.entries(identityColumns).every(([key, column]) => {
      const desired = source.binding[key] ?? null,
        retained = existing[column] ?? null;
      // Ethereum address casing is presentation. Retain the original bytes;
      // compare the same validated 160-bit address, including proxy identity.
      return addressColumns.has(key) &&
        typeof desired === 'string' &&
        typeof retained === 'string' &&
        /^0x[0-9a-fA-F]{40}$/u.test(desired) &&
        /^0x[0-9a-fA-F]{40}$/u.test(retained)
        ? desired.toLowerCase() === retained.toLowerCase()
        : desired === retained;
    })
  );
}

/** Called only within the already authenticated, independently approved Root
 * mutation. Keep the recipient scope bounded to this approved allocation and
 * restore the owner scope before the ordinary audit/outbox owner continues. */
export async function materializeCatalogueProjection(
  client: PoolClient,
  context: MutationContext,
  source: CatalogueProjectionSource & { versionId: string; platformContractId: string },
  recipient: { participantId: string; privacyDomainId: string },
  adoptExistingBindingId?: string,
) {
  if (context.catalogOperationId !== 'CFG-OP-PLATFORM-CREATE-ALLOCATION')
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const scope = async (participant: string, privacy: string) =>
    client.query(
      `select openpc.set_request_context('PARTICIPANT',$1,$2,current_setting('openpc.operation_id')::uuid,$3,true)`,
      [participant, privacy, context.actionIntentId],
    );
  await scope(recipient.participantId, recipient.privacyDomainId);
  const active = await client.query(
    `select 1 from control.participant participant
     join control.privacy_domain privacy on privacy.participant_id=participant.participant_id
     where participant.participant_id=$1 and privacy.privacy_domain_id=$2
       and participant.state='ACTIVE' and participant.archived_at is null and privacy.state='ACTIVE'`,
    [recipient.participantId, recipient.privacyDomainId],
  );
  if (active.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
  // The registration guards recognize only this exact approved allocation,
  // together with the Root binding already fenced by the catalogue owner.
  await client.query(
    `select set_config('openpc.platform_catalogue_projection_operation',$1,true)`,
    [context.catalogOperationId],
  );
  let ids: { logicalContractId: string; abiArtifactId: string; runtimeBindingId: string };
  if (adoptExistingBindingId) {
    const selected = await client.query<Record<string, unknown>>(
      `select binding.*,artifact.abi_digest,artifact.canonical_abi_bytes,artifact.canonical_abi
       from control.contract_runtime_binding binding join control.abi_artifact artifact
         on artifact.participant_id=binding.participant_id and artifact.privacy_domain_id=binding.privacy_domain_id
         and artifact.abi_artifact_id=binding.abi_artifact_id
       where binding.participant_id=$1 and binding.privacy_domain_id=$2 and binding.runtime_binding_id=$3
       for share of binding,artifact`,
      [recipient.participantId, recipient.privacyDomainId, adoptExistingBindingId],
    );
    if (selected.rowCount !== 1 || !matchesCatalogueProjection(source, selected.rows[0]!))
      throw new ConfigurationRepositoryError('PC-FACT-4001');
    const row = selected.rows[0]!;
    ids = {
      logicalContractId: String(row.logical_contract_id),
      abiArtifactId: String(row.abi_artifact_id),
      runtimeBindingId: adoptExistingBindingId,
    };
  } else {
    // A later immutable version of this same Root-owned contract keeps its
    // existing scoped logical ID. Names alone never authorize adoption.
    const priorLogical = await client.query<{ id: string }>(
      `select distinct projection.logical_contract_id::text id
       from control.platform_contract_projection projection
       join control.platform_contract_allocation allocation on allocation.allocation_id=projection.allocation_id
         and allocation.platform_context_id=projection.platform_context_id
       join control.platform_contract_version version on version.platform_context_id=allocation.platform_context_id
         and version.platform_contract_version_id=allocation.platform_contract_version_id
       where projection.recipient_participant_id=$1 and projection.recipient_privacy_domain_id=$2
         and version.platform_contract_id=$3
         and version.platform_context_id::text=current_setting('openpc.platform_catalogue_context_id',true)
       limit 2`,
      [recipient.participantId, recipient.privacyDomainId, source.platformContractId],
    );
    if ((priorLogical.rowCount ?? 0) > 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
    const logicalId =
      priorLogical.rows[0]?.id ??
      (
        await client.query<{ id: string }>(
          `insert into control.logical_contract_asset(participant_id,privacy_domain_id,logical_name,display_name)
       values($1,$2,$3,$4) returning logical_contract_id::text as id`,
          [
            recipient.participantId,
            recipient.privacyDomainId,
            source.logicalName,
            source.displayName,
          ],
        )
      ).rows[0]!.id;
    // A scoped digest is unique. Reuse the original ABI/provenance when exact
    // bytes already exist; never rewrite another import's original evidence.
    const abi = await client.query<{ id: string; bytes: Buffer }>(
      `select abi_artifact_id::text as id,canonical_abi_bytes as bytes from control.abi_artifact
       where participant_id=$1 and privacy_domain_id=$2 and abi_digest=$3`,
      [recipient.participantId, recipient.privacyDomainId, source.abiDigest],
    );
    let abiId = abi.rows[0]?.id;
    if (abiId && !source.canonicalAbiBytes.equals(abi.rows[0]!.bytes))
      throw new ConfigurationRepositoryError('PC-FACT-4001');
    if (!abiId) {
      const inserted = await client.query<{ id: string }>(
        `insert into control.abi_artifact(participant_id,privacy_domain_id,provenance_source,provenance_locator,
         provenance_retrieved_at,provenance_source_digest,canonical_abi_bytes,canonical_abi,abi_digest)
         values($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9) returning abi_artifact_id::text as id`,
        [
          recipient.participantId,
          recipient.privacyDomainId,
          source.provenance.source,
          source.provenance.locator,
          source.provenance.retrievedAt,
          source.provenance.sourceDigest,
          source.canonicalAbiBytes,
          JSON.stringify(source.canonicalAbi),
          source.abiDigest,
        ],
      );
      abiId = inserted.rows[0]!.id;
    }
    const binding = source.binding;
    const inserted = await client.query<{ id: string }>(
      `insert into control.contract_runtime_binding(participant_id,privacy_domain_id,logical_contract_id,
       abi_artifact_id,chain_id,network_id,genesis_digest,contract_address,code_digest,proxy_address,
       implementation_address,implementation_code_digest,abi_version,transaction_policy,catalogue_version_id)
       values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15) returning runtime_binding_id::text as id`,
      [
        recipient.participantId,
        recipient.privacyDomainId,
        logicalId,
        abiId,
        binding.chainId,
        binding.networkId,
        binding.genesisDigest,
        binding.contractAddress,
        binding.codeDigest,
        binding.proxyAddress ?? null,
        binding.implementationAddress ?? null,
        binding.implementationCodeDigest ?? null,
        binding.abiVersion,
        binding.transactionPolicy ? JSON.stringify(binding.transactionPolicy) : null,
        source.versionId,
      ],
    );
    ids = {
      logicalContractId: logicalId,
      abiArtifactId: abiId,
      runtimeBindingId: inserted.rows[0]!.id,
    };
  }
  await client.query(`select set_config('openpc.platform_catalogue_projection_operation','',true)`);
  await scope(context.authorization.participantId, context.authorization.privacyDomainId);
  return ids;
}
