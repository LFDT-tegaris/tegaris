/** Existing policy owners' exact positive lifecycle commands. Registration
 * selects administrative scope; immutable inputs, approval and activation
 * fences remain responsibilities of their owning services. */
export const policyLifecycleOperations = Object.freeze([
  {
    catalogOperationId: 'POL-OP-CREATE-VERSION',
    actionIntentId: 'ACT-POLICY_VERSIONS_CREATE_RESOURCE-V1',
    resourceType: 'policy-version',
    operationClass: 'CREATE',
    makerCheckerRequired: false,
    stepUpRequired: false,
    aggregateType: 'policy-version',
  },
  {
    catalogOperationId: 'SIM-OP-EVALUATE',
    actionIntentId: 'ACT-POLICY_CREATE_SIMULATION-V1',
    resourceType: 'policy',
    operationClass: 'CREATE',
    makerCheckerRequired: false,
    stepUpRequired: false,
    aggregateType: 'policy-simulation',
  },
  // Public preparation records precede the normative release/activate commands.
  // They do not publish a release or activate runtime authority.
  {
    catalogOperationId: 'POL-OP-CREATE-RELEASE-BUNDLE',
    actionIntentId: 'ACT-RELEASE_BUNDLES_CREATE_RESOURCE-V1',
    resourceType: 'release-bundles',
    operationClass: 'CREATE',
    makerCheckerRequired: false,
    stepUpRequired: false,
    aggregateType: 'release-bundle',
  },
  {
    catalogOperationId: 'POL-OP-RELEASE',
    actionIntentId: 'ACT-POLICY_ACTIVATE_PUBLISH-V1',
    resourceType: 'release-bundle',
    operationClass: 'ACTIVATE',
    makerCheckerRequired: true,
    stepUpRequired: true,
    aggregateType: 'release-bundle',
  },
  {
    catalogOperationId: 'POL-OP-CREATE-ACTIVATION-OCCURRENCE',
    actionIntentId: 'ACT-ACTIVATION_OCCURRENCES_CREATE_RESOURCE-V1',
    resourceType: 'activation-occurrences',
    operationClass: 'CREATE',
    makerCheckerRequired: false,
    stepUpRequired: false,
    aggregateType: 'activation-occurrence',
  },
  {
    catalogOperationId: 'POL-OP-ACTIVATE',
    actionIntentId: 'ACT-POLICY_ACTIVATE_RELEASE-V1',
    resourceType: 'release',
    operationClass: 'ACTIVATE',
    makerCheckerRequired: true,
    stepUpRequired: true,
    aggregateType: 'activation-occurrence',
  },
] as const);

export const policyVersionCreateOperation = policyLifecycleOperations[0];

export function policyLifecycleOperationForAction(actionIntentId: string) {
  return policyLifecycleOperations.find((entry) => entry.actionIntentId === actionIntentId);
}
