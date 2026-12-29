import {
  configurationMutationOperation,
  policySetDraftOperation,
} from './configuration-operations.js';
import { onboardingOperations } from './onboarding-identifiers.js';
import { foundationPolicyAdministration } from './foundation-policy-contract.js';
import { participantMutationOperations } from './participant-mutation-operations.js';
import { runtimeCeilingOperation } from './runtime-ceiling-operation.js';
import { runtimePublicationReadAction } from './runtime-publication-contract.js';
import {
  participantConfigurationAdministration,
  participantConfigurationReads,
} from './configuration-administration.js';
import { policyLifecycleOperations } from './policy-lifecycle-operations.js';
import { policyActivationRecoveryOperation } from './policy-activation-recovery-operation.js';
import { identityMutationOperations } from './identity-mutation-operations.js';
import {
  moduleLifecycleOperations,
  moduleRegistrationOperation,
  moduleSuccessorOperation,
} from './module-mutation-operations.js';

/** Server-owned classification; registration alone does not grant permission. */
export interface AdministrativeOperation {
  readonly catalogOperationId: string;
  readonly actionIntentId: string;
  readonly resourceType: string;
  readonly operationClass: string;
  readonly context: 'PLATFORM' | 'PARTICIPANT';
  /** Retained Platform-root workflow; its owner still proves exact issuance. */
  readonly legacyPlatformContext?: boolean;
  readonly ownerModuleId: string;
  readonly target:
    | 'NEW_PARTICIPANT'
    | 'PARTICIPANT_RESOURCE'
    | 'ACTIVE_FOUNDATION_POLICY'
    | 'MODULE_RESOURCE'
    | 'RUNTIME_CEILING';
}

const participantCreate = participantMutationOperations.find(
  (operation) => operation.catalogOperationId === onboardingOperations.createParticipant,
);
if (!participantCreate) throw new Error('Participant creation operation is not registered');
const policySetDraft = configurationMutationOperation(policySetDraftOperation.catalogOperationId);
export const policyLifecycleModuleId = 'pc.policy.lifecycle';

/** Read actions needed by the registered Participant module and policy-set owners. */
export const participantAdministrativeReadActions = {
  modules: 'ACT-MODULES_READ_COLLECTION-V1',
  module: 'ACT-MODULES_READ_RESOURCE-V1',
  policySets: 'ACT-POLICY_SETS_READ_COLLECTION-V1',
  policySet: 'ACT-POLICY_SETS_READ_RESOURCE-V1',
  policyVersions: 'ACT-POLICY_VERSIONS_READ_COLLECTION-V1',
  policyVersion: 'ACT-POLICY_VERSIONS_READ_RESOURCE-V1',
  operation: 'ACT-OPERATIONS_READ_OPERATION-V1',
} as const;
export const participantAdministrativeReads = Object.freeze([
  ...participantConfigurationReads,
  ...(
    [
      [participantAdministrativeReadActions.policyVersions, 'policy-version', true],
      [participantAdministrativeReadActions.policyVersion, 'policy-version', false],
      ['ACT-RELEASE_BUNDLES_READ_COLLECTION-V1', 'release-bundles', true],
      ['ACT-RELEASE_BUNDLES_READ_RESOURCE-V1', 'release-bundles', false],
      ['ACT-ACTIVATION_OCCURRENCES_READ_COLLECTION-V1', 'activation-occurrences', true],
      ['ACT-ACTIVATION_OCCURRENCES_READ_RESOURCE-V1', 'activation-occurrences', false],
    ] as const
  ).map(([actionIntentId, resourceType, collection]) =>
    Object.freeze({ actionIntentId, resourceType, collection }),
  ),
  Object.freeze({
    actionIntentId: runtimePublicationReadAction,
    resourceType: 'runtime-targets',
    collection: false,
  }),
  Object.freeze({
    actionIntentId: participantAdministrativeReadActions.modules,
    resourceType: 'modules',
    collection: true,
  }),
  Object.freeze({
    actionIntentId: participantAdministrativeReadActions.module,
    resourceType: 'modules',
    collection: false,
  }),
  Object.freeze({
    actionIntentId: participantAdministrativeReadActions.policySets,
    resourceType: 'policy-sets',
    collection: true,
  }),
  Object.freeze({
    actionIntentId: participantAdministrativeReadActions.policySet,
    resourceType: 'policy-sets',
    collection: false,
  }),
  Object.freeze({
    actionIntentId: participantAdministrativeReadActions.operation,
    resourceType: 'operations',
    collection: false,
  }),
]);

/** Initial entries needed by the onboarding and policy-set owners. */
export const administrativeOperations: readonly AdministrativeOperation[] = Object.freeze([
  Object.freeze({
    ...policyActivationRecoveryOperation,
    context: 'PARTICIPANT' as const,
    ownerModuleId: policyLifecycleModuleId,
    target: 'PARTICIPANT_RESOURCE' as const,
  }),
  ...participantMutationOperations
    .filter(
      (operation) => operation.catalogOperationId === onboardingOperations.narrowAssignmentScope,
    )
    .map((operation) =>
      Object.freeze({
        ...operation,
        context: 'PARTICIPANT' as const,
        ownerModuleId: 'pc.identity',
        target: 'PARTICIPANT_RESOURCE' as const,
      }),
    ),
  ...participantMutationOperations
    .filter((operation) =>
      ['ID-OP-ENVELOPE-CREATE', 'ID-OP-ENVELOPE-ACTIVATE'].includes(operation.catalogOperationId),
    )
    .map((operation) =>
      Object.freeze({
        ...operation,
        context: 'PARTICIPANT' as const,
        legacyPlatformContext: true,
        ownerModuleId: 'pc.identity',
        target: 'PARTICIPANT_RESOURCE' as const,
      }),
    ),
  ...participantConfigurationAdministration.map((operation) =>
    Object.freeze({
      ...operation,
      context: 'PARTICIPANT' as const,
      ownerModuleId: 'pc.config.assets',
      target: 'PARTICIPANT_RESOURCE' as const,
    }),
  ),
  ...policyLifecycleOperations.map((operation) =>
    Object.freeze({
      ...operation,
      context: 'PARTICIPANT' as const,
      ownerModuleId: policyLifecycleModuleId,
      target: 'PARTICIPANT_RESOURCE' as const,
    }),
  ),
  ...identityMutationOperations
    .filter((operation) =>
      [
        'ID-OP-WALLET-BINDING-CREATE',
        onboardingOperations.provisionPrincipal,
        onboardingOperations.activatePrincipal,
        onboardingOperations.issueWorkload,
        onboardingOperations.rotateWorkload,
      ].includes(operation.catalogOperationId),
    )
    .map((operation) =>
      Object.freeze({
        ...operation,
        context: 'PARTICIPANT' as const,
        ownerModuleId: 'pc.identity',
        target: 'PARTICIPANT_RESOURCE' as const,
      }),
    ),
  Object.freeze({
    ...runtimeCeilingOperation,
    context: 'PLATFORM',
    ownerModuleId: 'pc.identity',
    target: 'RUNTIME_CEILING',
  }),
  Object.freeze({
    catalogOperationId: participantCreate.catalogOperationId,
    actionIntentId: participantCreate.actionIntentId,
    resourceType: participantCreate.resourceType,
    operationClass: participantCreate.operationClass,
    context: 'PLATFORM',
    ownerModuleId: 'pc.participant.governance',
    target: 'NEW_PARTICIPANT',
  }),
  Object.freeze({
    catalogOperationId: policySetDraft.catalogOperationId,
    actionIntentId: policySetDraft.actionIntentId,
    resourceType: policySetDraft.resourceType,
    operationClass: policySetDraft.operationClass,
    context: 'PARTICIPANT',
    ownerModuleId: policyLifecycleModuleId,
    target: 'PARTICIPANT_RESOURCE',
  }),
  Object.freeze({
    catalogOperationId: foundationPolicyAdministration.updateOperation,
    actionIntentId: foundationPolicyAdministration.updateAction,
    resourceType: foundationPolicyAdministration.resourceType,
    operationClass: 'UPDATE',
    context: 'PLATFORM',
    // The installation's administrative ceiling is core governance, not a
    // Participant policy-lifecycle capability.
    ownerModuleId: 'pc.foundation.kernel',
    target: 'ACTIVE_FOUNDATION_POLICY',
  }),
  ...[
    moduleRegistrationOperation,
    ...moduleLifecycleOperations.filter(
      (operation) =>
        operation.operationClass === 'CREATE' ||
        operation.operationClass === 'ACTIVATE' ||
        operation.catalogOperationId === moduleSuccessorOperation.catalogOperationId,
    ),
  ].map((operation) =>
    Object.freeze({
      catalogOperationId: operation.catalogOperationId,
      actionIntentId: operation.actionIntentId,
      resourceType: operation.resourceType,
      operationClass: operation.operationClass,
      context: 'PARTICIPANT' as const,
      ownerModuleId: 'pc.module.framework',
      target: 'MODULE_RESOURCE' as const,
    }),
  ),
]);

/** Match the owner's exact contract; callers independently establish target and authority. */
export function administrativeOperation(input: {
  readonly catalogOperationId: string;
  readonly actionIntentId: string;
  readonly resourceType: string;
  readonly operationClass: string;
}): AdministrativeOperation | undefined {
  const matches = administrativeOperations.filter(
    (operation) =>
      operation.catalogOperationId === input.catalogOperationId &&
      operation.actionIntentId === input.actionIntentId &&
      operation.resourceType === input.resourceType &&
      operation.operationClass === input.operationClass,
  );
  return matches.length === 1 ? matches[0] : undefined;
}
