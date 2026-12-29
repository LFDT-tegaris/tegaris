import {
  governedDecisionVerificationKey,
  governedMakerVerificationKey,
  moduleUpgradeVerificationKey,
} from './governed-step-up';
export const foundationConfirmationKey = 'openpc:foundation-policy-confirmation-original:v1';
export const foundationPolicyOriginalKey = 'openpc:foundation-policy-original:v1';
export const platformInvitationCustodyKey = 'openpc:platform-invitation-custody-original:v1';
export const platformInvitationVerificationKey =
  'openpc:platform-invitation-verification-original:v1';
export const platformScopeHandoffKey = 'openpc:platform-scope-handoff-original:v1';
export const platformScopeHandoffDecisionKey = 'openpc:platform-scope-handoff-decision:v1';
export const platformHandoffAssignmentKey = 'openpc:platform-handoff-assignment-original:v1';
export const platformHandoffVerificationKey = 'openpc:platform-handoff-verification-original:v1';
export const legacyPlatformCeilingKey = 'openpc:platform-ceiling-review:v1';
export const platformBootstrapDecisionKey = 'openpc:platform-bootstrap-decision-original:v1';
export const platformBootstrapMakerKey = 'openpc:platform-bootstrap-maker-original:v1';
export const runtimeCeilingOriginalKey = 'openpc:runtime-ceiling-original:v1';
export const platformCatalogueOriginalKey = 'openpc:platform-catalogue-original:v1';
export const platformCatalogueDecisionKey = 'openpc:platform-catalogue-decision:v1';
export const runtimeCeilingDecisionKey = 'openpc:runtime-ceiling-decision-original:v1';

export const platformCustodyChangedEvent = 'openpc:platform-custody-changed';
export function notifyPlatformCustodyChange() {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(platformCustodyChangedEvent));
}

export function otherPlatformBootstrapOriginalPresent(except: string) {
  try {
    return [
      foundationConfirmationKey,
      foundationPolicyOriginalKey,
      platformInvitationCustodyKey,
      platformInvitationVerificationKey,
      platformScopeHandoffKey,
      platformScopeHandoffDecisionKey,
      platformHandoffAssignmentKey,
      platformHandoffVerificationKey,
      legacyPlatformCeilingKey,
      platformBootstrapDecisionKey,
      platformBootstrapMakerKey,
      runtimeCeilingOriginalKey,
      platformCatalogueOriginalKey,
      platformCatalogueDecisionKey,
      runtimeCeilingDecisionKey,
      governedMakerVerificationKey,
      governedDecisionVerificationKey,
      moduleUpgradeVerificationKey,
    ].some((key) => key !== except && localStorage.getItem(key) !== null);
  } catch {
    return true;
  }
}

// Deny the legacy handoff if local custody cannot be inspected.
export function hasPlatformBootstrapOriginal() {
  return otherPlatformBootstrapOriginalPresent('');
}
