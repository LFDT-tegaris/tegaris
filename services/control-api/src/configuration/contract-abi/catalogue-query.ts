import { availableRecipientAllocation } from '../platform-contract-catalogue/recipient-reads.js';
import type { PoolClient } from 'pg';
import { selectPage, type ListRequest } from '../pagination.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';
import { bindingRecord, type RuntimeBindingCatalogueRecord } from './binding-record.js';
export { runtimeBindingCatalogueRecordSchema } from './binding-record.js';

type CatalogueRow = RuntimeBindingCatalogueRecord & { readonly updatedAt: string };
type SummaryRow = Omit<CatalogueRow, 'transactionPolicy'>;

/** Joined metadata uses per-binding live read authorization. Immutable binding
 * creation time supplies its stable pagination timestamp. */
export function readBindingCatalogue(client: PoolClient, request: ListRequest, summary = false) {
  if (request.visibility === undefined)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
  let filter = request.filter;
  if (filter?.field === 'contractAddress') {
    if (!/^0x[0-9a-fA-F]{0,40}$/u.test(filter.value))
      throw new ConfigurationRepositoryError(configurationErrorCodes.invalidInput);
    filter = { ...filter, value: filter.value.toLowerCase() };
  }
  if (filter?.field === 'displayName') filter = { ...filter, value: filter.value.toLowerCase() };
  return selectPage<
    SummaryRow,
    Omit<RuntimeBindingCatalogueRecord, 'transactionPolicy'> | RuntimeBindingCatalogueRecord
  >(
    client,
    { ...request, filter },
    {
      table: `(select binding.*, binding.created_at as updated_at, artifact.abi_digest,
                    logical.logical_name, logical.display_name
               from control.contract_runtime_binding binding
               join control.abi_artifact artifact on artifact.abi_artifact_id=binding.abi_artifact_id
                and artifact.participant_id=binding.participant_id and artifact.privacy_domain_id=binding.privacy_domain_id
               join control.logical_contract_asset logical on logical.logical_contract_id=binding.logical_contract_id
                and logical.participant_id=binding.participant_id and logical.privacy_domain_id=binding.privacy_domain_id
               where binding.state='BOUND' and ${availableRecipientAllocation('binding', 'runtime_binding_id')}
            ) contract_runtime_binding`,
      visibilityAlias: 'contract_runtime_binding',
      idColumn: 'runtime_binding_id',
      projection: `runtime_binding_id as "runtimeBindingId", logical_contract_id as "logicalContractId",
      abi_artifact_id as "abiArtifactId", chain_id as "chainId", network_id as "networkId",
      contract_address as "contractAddress", code_digest as "codeDigest", genesis_digest as "genesisDigest",
      proxy_address as "proxyAddress", implementation_address as "implementationAddress",
      implementation_code_digest as "implementationCodeDigest", abi_digest as "abiDigest", abi_version as "abiVersion",
      ${summary ? '' : 'transaction_policy as "transactionPolicy",'}state,policy_generation_digest as "policyGenerationDigest",
      revision::text,created_at::text as "createdAt",updated_at::text as "updatedAt",
      logical_name as "logicalName",display_name as "displayName"`,
      filterColumns: {
        chainId: 'chain_id',
        contractAddress: 'lower(contract_address)',
        displayName: 'lower(display_name)',
        state: 'state',
        logicalContractId: 'logical_contract_id::text',
        abiArtifactId: 'abi_artifact_id::text',
      },
      rowId: (row) => row.runtimeBindingId,
      rowUpdatedAt: (row) => row.updatedAt,
      map: ({ updatedAt: _updatedAt, ...row }) => bindingRecord(row),
    },
  );
}
