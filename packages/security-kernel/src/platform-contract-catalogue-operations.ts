/** One admitted 1 MiB ABI source plus base64 provenance and canonical JSON.
 * A wire bound only; native ABI shape, bytes and all authority checks remain mandatory. */
export const platformCatalogueWireBodyBytes = 4 * 1024 * 1024;

/** Catalogue commands reuse the existing contract configuration permissions.
 * Admission to Platform context does not itself supply any of those permissions. */
export const platformContractCatalogueOperations = [
  {
    catalogOperationId: 'CFG-OP-PLATFORM-IMPORT-ABI',
    actionIntentId: 'ACT-ABI_ARTIFACTS_CREATE_RESOURCE-V1',
    resourceType: 'abi-artifact',
    aggregateType: 'platform-abi-artifact',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-CREATE-CONTRACT',
    actionIntentId: 'ACT-LOGICAL_CONTRACT_ASSETS_CREATE_RESOURCE-V1',
    resourceType: 'logical-contract-asset',
    aggregateType: 'platform-contract',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-CREATE-VERSION',
    actionIntentId: 'ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1',
    resourceType: 'contract-runtime-binding',
    aggregateType: 'platform-contract-version',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-CHANGE-VERSION-AVAILABILITY',
    actionIntentId: 'ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1',
    resourceType: 'contract-runtime-binding',
    aggregateType: 'platform-contract-version-availability-change',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-CREATE-ALLOCATION',
    actionIntentId: 'ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1',
    resourceType: 'contract-runtime-binding',
    aggregateType: 'platform-contract-allocation',
  },
  {
    // A newly governed change command; its body CAS-binds the existing
    // allocation revision. This retains the original allocation/projection IDs.
    catalogOperationId: 'CFG-OP-PLATFORM-CHANGE-ALLOCATION',
    actionIntentId: 'ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1',
    resourceType: 'contract-runtime-binding',
    aggregateType: 'platform-contract-allocation-change',
  },
] as const;

export function platformContractCatalogueOperation(catalogOperationId: string | undefined) {
  return platformContractCatalogueOperations.find(
    (entry) => entry.catalogOperationId === catalogOperationId,
  );
}

export const platformContractCatalogueReads = [
  {
    catalogOperationId: 'CFG-OP-PLATFORM-READ-ABI',
    actionIntentId: 'ACT-ABI_ARTIFACTS_READ_RESOURCE-V1',
    resourceType: 'abi-artifact',
    table: 'platform_abi_artifact',
    key: 'platform_abi_artifact_id',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-READ-CONTRACT',
    actionIntentId: 'ACT-LOGICAL_CONTRACT_ASSETS_READ_RESOURCE-V1',
    resourceType: 'logical-contract-asset',
    table: 'platform_contract',
    key: 'platform_contract_id',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-READ-VERSION',
    actionIntentId: 'ACT-CONTRACT_RUNTIME_BINDINGS_READ_RESOURCE-V1',
    resourceType: 'contract-runtime-binding',
    table: 'platform_contract_version',
    key: 'platform_contract_version_id',
  },
  {
    catalogOperationId: 'CFG-OP-PLATFORM-READ-ALLOCATION',
    actionIntentId: 'ACT-CONTRACT_RUNTIME_BINDINGS_READ_RESOURCE-V1',
    resourceType: 'contract-runtime-binding',
    table: 'platform_contract_allocation',
    key: 'allocation_id',
  },
] as const;

export const platformContractCatalogueCollections = platformContractCatalogueReads.map((entry) => ({
  ...entry,
  catalogOperationId: entry.catalogOperationId.replace('-READ-', '-LIST-'),
  // These are bounded summaries of this exact Root's owned records. Detail
  // reads already resolve the resource permission to that same Root. Keep the
  // identical action/Root fence, with no Participant-wide discovery permission.
  actionIntentId: entry.actionIntentId,
}));

export const platformContractCatalogueOperationRead = {
  catalogOperationId: 'CFG-OP-PLATFORM-READ-OPERATION',
  actionIntentId: 'ACT-OPERATIONS_READ_OPERATION-V1',
  resourceType: 'operations',
} as const;

export function platformContractCatalogueRead(catalogOperationId: string | undefined) {
  return (
    [...platformContractCatalogueReads, ...platformContractCatalogueCollections].find(
      (entry) => entry.catalogOperationId === catalogOperationId,
    ) ??
    (catalogOperationId === platformContractCatalogueOperationRead.catalogOperationId
      ? platformContractCatalogueOperationRead
      : undefined)
  );
}
