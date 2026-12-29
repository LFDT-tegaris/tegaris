/** Purpose-bound action and proof lifetime for the initial foundation-policy ceremony. */
export const foundationConfirmationAction = 'ACT-IDENTITY_UPDATE_STEP_UP-V1';
export const foundationConfirmationLifetimeMs = 5 * 60 * 1000;
export const foundationOperatorCount = 2;
export const foundationPolicySigningAuthorizationMaxLifetimeMs = 5 * 60 * 1000;
export const foundationPolicySigningAuthorizationDefaultLifetimeMs = 60 * 1000;

/** Exact Platform-owned operations for managing the administrative foundation policy. */
export const foundationPolicyAdministration = {
  readAction: 'ACT-PLATFORM_CONTROL_POLICY_READ_RESOURCE-V1',
  updateAction: 'ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1',
  updateOperation: 'ID-OP-PLATFORM-CONTROL-POLICY-UPDATE',
  resourceType: 'platform-control-policy',
} as const;
