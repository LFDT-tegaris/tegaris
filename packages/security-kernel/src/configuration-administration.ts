import { configurationMutationOperation } from './configuration-operations.js';
import { contractReadActions } from './contract-read-actions.js';

/** Bounded ordinary setup needed by contract execution and protected reads.
 * No indexer, recovery, deletion or unrelated configuration is admitted here. */
export const participantConfigurationAdministration = Object.freeze(
  (
    [
      'CFG-OP-CREATE-ABI-ARTIFACT',
      'CFG-OP-CREATE-LOGICAL-CONTRACT',
      'CFG-OP-CREATE-RUNTIME-BINDING',
      'CFG-OP-CREATE-METHOD-POLICY',
      'CFG-OP-CREATE-EXPLORER-PROFILE',
      'CFG-OP-CREATE-PROVIDER-PROFILE',
      'CFG-OP-UPDATE-PROVIDER-PROFILE',
      'CFG-OP-QUALIFY-PROVIDER-PROFILE',
      'CFG-OP-CREATE-RUNTIME-TARGET',
      'CFG-OP-UPDATE-RUNTIME-TARGET',
      'CFG-OP-CREATE-CIGL-SETTINGS',
      'CFG-OP-CREATE-CIGL-ANALYSIS',
      'CFG-OP-UPDATE-CIGL-ANALYSIS',
      'CFG-OP-REVIEW-CIGL-ANALYSIS',
      'CFG-OP-CREATE-CIGL-GRANT',
      'CFG-OP-UPDATE-CIGL-GRANT',
      'CFG-OP-ACTIVATE-CIGL-PROFILES',
    ] as const
  ).map((operationId) => configurationMutationOperation(operationId)),
);

export const participantConfigurationReads = Object.freeze([
  {
    actionIntentId: 'ACT-PRIVACY_EXPLORER_PROFILES_READ_RESOURCE-V1',
    resourceType: 'privacy-explorer-profile',
    collection: false,
  },
  {
    actionIntentId: contractReadActions.logicalContracts,
    resourceType: 'logical-contract-assets',
    collection: true,
  },
  {
    actionIntentId: contractReadActions.methods,
    resourceType: 'contract-method-policies',
    collection: true,
  },
  { actionIntentId: contractReadActions.abis, resourceType: 'abi-artifacts', collection: true },
  {
    actionIntentId: contractReadActions.bindings,
    resourceType: 'contract-runtime-bindings',
    collection: true,
  },
  {
    actionIntentId: contractReadActions.abi,
    resourceType: 'abi-artifact',
    collection: false,
  },
  {
    actionIntentId: contractReadActions.logicalContract,
    resourceType: 'logical-contract-asset',
    collection: false,
  },
  {
    actionIntentId: contractReadActions.binding,
    resourceType: 'contract-runtime-binding',
    collection: false,
  },
  {
    actionIntentId: contractReadActions.method,
    resourceType: 'contract-method-policy',
    collection: false,
  },
  {
    actionIntentId: 'ACT-PROVIDER_PROFILES_READ_COLLECTION-V1',
    resourceType: 'provider-profiles',
    collection: true,
  },
  {
    actionIntentId: 'ACT-PROVIDER_PROFILES_READ_RESOURCE-V1',
    resourceType: 'provider-profiles',
    collection: false,
  },
  {
    actionIntentId: 'ACT-RUNTIME_TARGETS_READ_COLLECTION-V1',
    resourceType: 'runtime-targets',
    collection: true,
  },
  {
    actionIntentId: 'ACT-CIGL_SETTINGS_READ_RESOURCE-V1',
    resourceType: 'cigl-settings',
    collection: false,
  },
  {
    actionIntentId: 'ACT-CIGL_ANALYSES_READ_RESOURCE-V1',
    resourceType: 'cigl-analysis',
    collection: false,
  },
  {
    actionIntentId: 'ACT-CIGL_GRANTS_READ_RESOURCE-V1',
    resourceType: 'cigl-grant',
    collection: false,
  },
] as const);
