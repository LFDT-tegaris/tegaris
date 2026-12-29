/** Canonical governed retry of an existing policy activation. Registration
 * selects administrative scope; it grants neither recovery nor serving. */
export const policyActivationRecoveryOperation = Object.freeze({
  catalogOperationId: 'CFG-OP-RECOVER-POLICY-ACTIVATION',
  actionIntentId: 'ACT-FLEET_RECOVER_OCCURRENCE-V1',
  resourceType: 'activation-occurrence',
  operationClass: 'RECOVER',
  makerCheckerRequired: true,
  stepUpRequired: true,
  aggregateType: 'policy-activation-recovery',
} as const);
