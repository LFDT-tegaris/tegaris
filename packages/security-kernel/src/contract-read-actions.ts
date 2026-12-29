/** Registered Contract Configuration reads; metadata access never grants RPC use. */
export const contractReadActions = Object.freeze({
  abi: 'ACT-ABI_ARTIFACTS_READ_RESOURCE-V1',
  abis: 'ACT-ABI_ARTIFACTS_READ_COLLECTION-V1',
  logicalContracts: 'ACT-LOGICAL_CONTRACT_ASSETS_READ_COLLECTION-V1',
  method: 'ACT-CONTRACT_METHOD_POLICIES_READ_RESOURCE-V1',
  methods: 'ACT-CONTRACT_METHOD_POLICIES_READ_COLLECTION-V1',
  logicalContract: 'ACT-LOGICAL_CONTRACT_ASSETS_READ_RESOURCE-V1',
  binding: 'ACT-CONTRACT_RUNTIME_BINDINGS_READ_RESOURCE-V1',
  bindings: 'ACT-CONTRACT_RUNTIME_BINDINGS_READ_COLLECTION-V1',
} as const);
