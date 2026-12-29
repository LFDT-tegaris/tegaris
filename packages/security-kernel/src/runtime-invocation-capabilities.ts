/** Actor-facing codes from C17 rpc_invocation_capability_registry_v2.
 * Grants are distinct from management action intents and from transport names.
 * Possessing a grant never establishes profile support or complete runtime authority. */
export const runtimeInvocationCapabilityIds = Object.freeze({
  callResultDisclosure: 'CALL_RESULT_DISCLOSURE',
  gasEstimateDisclosure: 'GAS_ESTIMATE_DISCLOSURE',
  accessListDisclosure: 'ACCESS_LIST_DISCLOSURE',
  unsignedTransactionPreparation: 'UNSIGNED_TRANSACTION_PREPARATION',
  signedTransactionSubmission: 'SIGNED_TRANSACTION_SUBMISSION',
  operationStatusDisclosure: 'OPERATION_STATUS_DISCLOSURE',
  multiCallSimulationDisclosure: 'MULTI_CALL_SIMULATION_DISCLOSURE',
} as const);
export const runtimeInvocationCapabilities = [
  runtimeInvocationCapabilityIds.callResultDisclosure,
  runtimeInvocationCapabilityIds.gasEstimateDisclosure,
  runtimeInvocationCapabilityIds.accessListDisclosure,
  runtimeInvocationCapabilityIds.unsignedTransactionPreparation,
  runtimeInvocationCapabilityIds.signedTransactionSubmission,
  runtimeInvocationCapabilityIds.operationStatusDisclosure,
  runtimeInvocationCapabilityIds.multiCallSimulationDisclosure,
] as const;
export type RuntimeInvocationCapability = (typeof runtimeInvocationCapabilities)[number];
