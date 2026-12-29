import { abiSourceLabel } from '../contract-abi/provenance.js';
import { z } from 'zod';
import type { PoolClient } from 'pg';
import { ConfigurationRepositoryError } from '../persistence/types.js';
import { platformContractCatalogueCollections } from '../../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import type { ReadContext } from '../persistence/scoped-read.js';
import { readAllocationRecipientNames } from './recipient-names.js';

export const platformCatalogueCollectionQuery = z.strictObject({
  platformContextId: z.uuid(),
  afterId: z.uuid().optional(),
  platformContractId: z.uuid().optional(),
  anchorVersionId: z.uuid().optional(),
  recipientParticipantId: z.uuid().optional(),
  recipientPrivacyDomainId: z.uuid().optional(),
  limit: z.coerce.number().int().min(1).max(50).default(25),
  q: z
    .string()
    .max(160)
    // eslint-disable-next-line no-control-regex -- Reject ASCII controls in catalogue search input.
    .refine((v) => !/[\u0000-\u001f\u007f]/u.test(v))
    .transform((v) => v.trim())
    .default(''),
});
export type PlatformCatalogueCollectionQuery = z.infer<typeof platformCatalogueCollectionQuery>;

/** Bounded summaries only: original ABI/source bytes remain on the exact read. */
export async function readPlatformCatalogueCollection(
  client: PoolClient,
  catalogOperationId: string | undefined,
  query: PlatformCatalogueCollectionQuery,
  context: ReadContext,
) {
  const operation = platformContractCatalogueCollections.find(
    (entry) => entry.catalogOperationId === catalogOperationId,
  );
  if (!operation) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  if (
    (query.recipientParticipantId || query.recipientPrivacyDomainId) &&
    operation.table !== 'platform_contract_allocation'
  )
    throw new ConfigurationRepositoryError('PC-DATA-6004');
  if (
    query.platformContractId &&
    operation.table !== 'platform_contract_version' &&
    operation.table !== 'platform_contract_allocation'
  )
    throw new ConfigurationRepositoryError('PC-DATA-6004');
  if (
    query.anchorVersionId &&
    (!query.platformContractId || operation.table !== 'platform_contract_version')
  )
    throw new ConfigurationRepositoryError('PC-DATA-6004');
  const label =
    operation.table === 'platform_contract'
      ? 'record.display_name'
      : operation.table === 'platform_abi_artifact'
        ? 'record.abi_digest'
        : 'contract.display_name';
  const join =
    operation.table === 'platform_contract_version'
      ? 'join control.platform_contract contract on contract.platform_contract_id=record.platform_contract_id and contract.platform_context_id=record.platform_context_id'
      : operation.table === 'platform_contract_allocation'
        ? `join control.platform_contract_version version on version.platform_contract_version_id=record.platform_contract_version_id and version.platform_context_id=record.platform_context_id
         join control.platform_contract contract on contract.platform_contract_id=version.platform_contract_id and contract.platform_context_id=record.platform_context_id
         left join control.participant recipient on recipient.participant_id=record.recipient_participant_id
         left join control.privacy_domain privacy on privacy.participant_id=record.recipient_participant_id and privacy.privacy_domain_id=record.recipient_privacy_domain_id`
        : '';
  const secondary =
    operation.table === 'platform_contract'
      ? 'record.logical_name'
      : operation.table === 'platform_contract_version'
        ? "(record.binding->>'networkId')||' · '||(record.binding->>'contractAddress')||' · '||record.version_label"
        : operation.table === 'platform_contract_allocation'
          ? "(version.binding->>'networkId')||' · '||version.version_label"
          : "'Immutable ABI'::text";
  const summary =
    operation.table === 'platform_contract_allocation'
      ? `jsonb_build_object('state',record.state,'sourceState',version.state,'contractState',contract.state,'methodCount',cardinality(record.method_signatures),'eventCount',cardinality(record.event_signatures),
          'versionId',record.platform_contract_version_id,'recipientId',record.recipient_participant_id,'recipientName',recipient.display_name,
          'privacyDomainId',record.recipient_privacy_domain_id,'privacyDomainName',privacy.domain_name,
          'recipientAvailable',recipient.state='ACTIVE' and recipient.archived_at is null and privacy.state='ACTIVE')`
      : operation.table === 'platform_contract_version'
        ? `jsonb_build_object('state',record.state,'network',record.binding->>'networkId','version',record.version_label,'createdAt',record.created_at)`
        : operation.table === 'platform_contract'
          ? `jsonb_build_object('state',record.state)`
          : `jsonb_build_object('state','IMMUTABLE')`;
  const searchText =
    `${label}||' '||${secondary}` +
    (operation.table === 'platform_abi_artifact'
      ? `||' '||coalesce(record.provenance->>'locator','')`
      : '') +
    (operation.table === 'platform_contract_allocation'
      ? `||' '||coalesce(recipient.display_name,'')||' '||coalesce(privacy.domain_name,'')`
      : '');
  // Table/column/expression identifiers are selected solely from the closed
  // operation catalogue above. Search text is a literal substring, never SQL.
  const parameters: unknown[] = [
    query.platformContextId,
    query.afterId ?? null,
    query.q,
    query.limit + 1,
  ];
  let recipientFilter = '';
  if (query.recipientParticipantId) {
    parameters.push(query.recipientParticipantId);
    recipientFilter += ` and record.recipient_participant_id=$${parameters.length}::uuid`;
  }
  if (query.recipientPrivacyDomainId) {
    parameters.push(query.recipientPrivacyDomainId);
    recipientFilter += ` and record.recipient_privacy_domain_id=$${parameters.length}::uuid`;
  }
  if (query.platformContractId) {
    parameters.push(query.platformContractId);
    const contractColumn =
      operation.table === 'platform_contract_allocation'
        ? 'version.platform_contract_id'
        : 'record.platform_contract_id';
    recipientFilter += ` and ${contractColumn}=$${parameters.length}::uuid`;
  }
  if (query.anchorVersionId) {
    parameters.push(query.anchorVersionId);
    recipientFilter += ` and exists (select 1 from control.platform_contract_version anchor
      where anchor.platform_contract_version_id=$${parameters.length}::uuid
        and anchor.platform_context_id=record.platform_context_id
        and anchor.platform_contract_id=record.platform_contract_id
        and anchor.binding->>'chainId'=record.binding->>'chainId'
        and anchor.binding->>'networkId'=record.binding->>'networkId'
        and anchor.binding->>'genesisDigest'=record.binding->>'genesisDigest'
        and lower(anchor.binding->>'contractAddress')=lower(record.binding->>'contractAddress'))`;
  }
  const result = await client.query<{
    id: string;
    label: string;
    secondary: string;
    revision: string;
    summary: Record<string, unknown>;
    sourceLocator?: string | null;
  }>(
    `select record.${operation.key}::text id,${label} label,${secondary} secondary,
       ${operation.table === 'platform_abi_artifact' ? "'1'::text" : 'record.revision::text'} revision,${summary} summary ${operation.table === 'platform_abi_artifact' ? `,record.provenance->>'locator' as "sourceLocator"` : ''}
     from control.${operation.table} record ${join}
     where record.platform_context_id=$1 and ($2::uuid is null or record.${operation.key}>$2::uuid)
       and ($3::text='' or strpos(lower(${searchText}),lower($3))>0) ${recipientFilter}
     order by record.${operation.key} limit $4`,
    parameters,
  );
  const items = result.rows
    .slice(0, query.limit)
    .map(({ sourceLocator, ...row }) =>
      operation.table === 'platform_abi_artifact'
        ? { ...row, secondary: abiSourceLabel(sourceLocator) }
        : row,
    );

  if (operation.table === 'platform_contract_allocation') {
    const names = await readAllocationRecipientNames(
      client,
      context,
      query.platformContextId,
      items
        .filter((row) => !row.summary.recipientName || !row.summary.privacyDomainName)
        .map((row) => row.id),
    );
    for (const item of items) {
      const recipient = names.get(item.id);
      if (recipient)
        item.summary = {
          ...item.summary,
          recipientName: recipient.participantName,
          privacyDomainName: recipient.privacyDomainName,
          recipientAvailable: recipient.available,
        };
    }
  }

  return { items, nextAfterId: result.rows.length > query.limit ? items.at(-1)!.id : null };
}
