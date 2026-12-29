import { availableRecipientAllocation } from '../platform-contract-catalogue/recipient-reads.js';
import type { PoolClient } from 'pg';
import { contractReadActions } from '../../../../../packages/security-kernel/src/contract-read-actions.js';
import type { LogicalContractRecord } from '../repositories/contract-assets.js';
import type { ContractMethodPolicyRecord } from '../ptv/contract-method-types.js';
import { contractMethodProjection } from '../ptv/contract-method-reads.js';
import { selectPage, type ListRequest } from '../pagination.js';
import type { ReadContext } from '../persistence/scoped-read.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';

const urn = (value: string) => `urn:openpc:resource:${value}`;
const timestamp = (value: string) =>
  new Date(value).toISOString().replace(/\.([0-9]{3})Z$/u, '.$1000Z');

/** Collection admission and per-resource disclosure must belong to the same live actor. */
export function assertContractCatalogueContext(
  context: ReadContext,
  request: ListRequest,
  collectionAction: string,
  resourceAction: string,
) {
  const visible = request.visibility;
  if (
    !visible ||
    context.actionIntentId !== collectionAction ||
    context.resourceId !== context.authorization.participantId ||
    visible.participantId !== context.authorization.participantId ||
    visible.privacyDomainId !== context.authorization.privacyDomainId ||
    visible.principalId !== context.authorization.principalId ||
    visible.sessionId !== context.authorization.sessionId ||
    visible.actionIntentId !== resourceAction
  )
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
}

export function readLogicalContractCatalogue(client: PoolClient, request: ListRequest) {
  if (request.visibility?.actionIntentId !== contractReadActions.logicalContract)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
  return selectPage<LogicalContractRecord & { updatedAt: string }, LogicalContractRecord>(
    client,
    request,
    {
      table: `(select asset.*,asset.created_at as updated_at from control.logical_contract_asset asset
          where ${availableRecipientAllocation('asset', 'logical_contract_id')}) logical_contract_asset`,
      visibilityAlias: 'logical_contract_asset',
      idColumn: 'logical_contract_id',
      projection: `logical_contract_id as "logicalContractId", logical_name as "logicalName", display_name as "displayName",
      policy_generation_digest as "policyGenerationDigest",revision::text,created_at::text as "createdAt",updated_at::text as "updatedAt"`,
      filterColumns: { displayName: 'display_name', logicalName: 'logical_name' },
      rowId: (row) => row.logicalContractId,
      rowUpdatedAt: (row) => row.updatedAt,
      map: ({ updatedAt: _updatedAt, ...row }) => ({
        ...row,
        logicalContractId: urn(row.logicalContractId),
        createdAt: timestamp(row.createdAt),
      }),
    },
  );
}

export function contractMethodRecord(row: ContractMethodPolicyRecord): ContractMethodPolicyRecord {
  return {
    ...row,
    contractMethodPolicyId: urn(row.contractMethodPolicyId),
    runtimeBindingId: urn(row.runtimeBindingId),
    abiArtifactId: urn(row.abiArtifactId),
    argumentRuleVersionId:
      row.argumentRuleVersionId === null ? null : urn(row.argumentRuleVersionId),
    createdAt: timestamp(row.createdAt),
  };
}
export function readContractMethodCatalogue(client: PoolClient, request: ListRequest) {
  if (request.visibility?.actionIntentId !== contractReadActions.method)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
  return selectPage<ContractMethodPolicyRecord & { updatedAt: string }, ContractMethodPolicyRecord>(
    client,
    request,
    {
      table: `(select method.*,method.created_at as updated_at from control.contract_method_policy method
          where ${availableRecipientAllocation('method', 'runtime_binding_id', 'method.canonical_signature')}) contract_method_policy`,
      visibilityAlias: 'contract_method_policy',
      idColumn: 'contract_method_policy_id',
      projection: `${contractMethodProjection},updated_at::text as "updatedAt"`,
      filterColumns: {
        runtimeBindingId: 'runtime_binding_id::text',
        canonicalSignature: 'canonical_signature',
        state: 'state',
      },
      rowId: (row) => row.contractMethodPolicyId,
      rowUpdatedAt: (row) => row.updatedAt,
      map: ({ updatedAt: _updatedAt, ...row }) => contractMethodRecord(row),
    },
  );
}

/** The summary retains the same collection and per-resource visibility fence. */
export function readContractMethodCatalogueSummary(client: PoolClient, request: ListRequest) {
  if (request.visibility?.actionIntentId !== contractReadActions.method)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
  type Summary = Pick<
    ContractMethodPolicyRecord,
    | 'contractMethodPolicyId'
    | 'runtimeBindingId'
    | 'abiArtifactId'
    | 'canonicalSignature'
    | 'selector'
    | 'revision'
    | 'requiredRoles'
    | 'approvalRequirement'
    | 'state'
  >;
  return selectPage<Summary & { updatedAt: string }, Summary>(client, request, {
    table: `(select method.*,method.created_at as updated_at from control.contract_method_policy method
      where ${availableRecipientAllocation('method', 'runtime_binding_id', 'method.canonical_signature')}) contract_method_policy`,
    visibilityAlias: 'contract_method_policy',
    idColumn: 'contract_method_policy_id',
    projection: `contract_method_policy_id as "contractMethodPolicyId",runtime_binding_id as "runtimeBindingId",abi_artifact_id as "abiArtifactId",canonical_signature as "canonicalSignature",selector,revision::text,required_roles as "requiredRoles",approval_requirement as "approvalRequirement",state,updated_at::text as "updatedAt"`,
    filterColumns: {
      runtimeBindingId: 'runtime_binding_id::text',
      canonicalSignature: 'canonical_signature',
      state: 'state',
    },
    rowId: (row) => row.contractMethodPolicyId,
    rowUpdatedAt: (row) => row.updatedAt,
    map: ({ updatedAt: _updatedAt, ...row }) => ({
      ...row,
      contractMethodPolicyId: urn(row.contractMethodPolicyId),
      runtimeBindingId: urn(row.runtimeBindingId),
      abiArtifactId: urn(row.abiArtifactId),
    }),
  });
}

/** Simulation selection needs only the method identity, signature, effect and state. */
export function readContractMethodSimulationSummary(client: PoolClient, request: ListRequest) {
  if (request.visibility?.actionIntentId !== contractReadActions.method)
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
  type Summary = Pick<
    ContractMethodPolicyRecord,
    'contractMethodPolicyId' | 'canonicalSignature' | 'effect' | 'state'
  >;
  return selectPage<Summary & { updatedAt: string }, Summary>(client, request, {
    table: `(select method.*,method.created_at as updated_at from control.contract_method_policy method
      where ${availableRecipientAllocation('method', 'runtime_binding_id', 'method.canonical_signature')}) contract_method_policy`,
    visibilityAlias: 'contract_method_policy',
    idColumn: 'contract_method_policy_id',
    projection: `contract_method_policy_id as "contractMethodPolicyId",canonical_signature as "canonicalSignature",effect,state,updated_at::text as "updatedAt"`,
    filterColumns: {
      runtimeBindingId: 'runtime_binding_id::text',
      canonicalSignature: 'canonical_signature',
      state: 'state',
    },
    rowId: (row) => row.contractMethodPolicyId,
    rowUpdatedAt: (row) => row.updatedAt,
    map: ({ updatedAt: _updatedAt, ...row }) => ({
      ...row,
      contractMethodPolicyId: urn(row.contractMethodPolicyId),
    }),
  });
}
