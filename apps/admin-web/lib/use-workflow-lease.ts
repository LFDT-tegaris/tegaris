'use client';

import { useCallback, useEffect, useRef, useState } from 'react';

// Draft edits and policy identity creation share origin-wide localStorage
// keys, so one lease covers both operations across tabs.
export const eventAuthoringLeaseName = 'openpc:event-authoring-custody:v1';
export const factAdmissionLeaseName = 'openpc:fact-admission-custody:v1';
export const readerAdmissionLeaseName = 'openpc:reader-admission-custody:v1';
export const policyReleaseLeaseName = 'openpc:policy-release-custody:v1';
export const policyComposerLeaseName = 'openpc:policy-composer-custody:v1';
export const roleApprovalLeaseName = 'openpc:role-approval-custody:v1';
export const groupApprovalLeaseName = 'openpc:group-approval-custody:v1';
export const invitationApprovalLeaseName = 'openpc:invitation-approval-custody:v1';
export const principalApprovalLeaseName = 'openpc:principal-approval-custody:v1';
export const workloadApprovalLeaseName = 'openpc:workload-approval-custody:v1';
export const participantEnvelopeLeaseName = 'openpc:participant-envelope-custody:v2';
export const sessionChangeLeaseName = 'openpc:session-change-custody:v1';
export const grantWorkflowLeaseName = 'openpc:grant-workflow-custody:v1';
export const privacyExplorerLeaseName = 'openpc:privacy-explorer-custody:v1';
export const platformAuthorityProofLeaseName = 'openpc:platform-bootstrap-maker:v1';
export const platformEnvelopeDecisionLeaseName = 'openpc:platform-bootstrap-maker:v1';
// Platform envelope and bootstrap mutations inspect each other's retained originals.
// Hold the same lock so that check and retention cannot race across tabs.
export const platformEnvelopeMakerLeaseName = 'openpc:platform-bootstrap-maker:v1';
export const firstAdministratorLeaseName = 'openpc:first-administrator-acceptance:v1';
export const deploymentLeaseName = 'openpc:deployment-custody:v1';
export const contractRegistrationLeaseName = 'openpc:contract-registration-custody:v1';
export const endpointLeaseName = 'openpc:notification-endpoint-custody:v1';
export const notificationLeaseName = 'openpc:notification-custody:v1';
export const workItemLeaseName = 'openpc:work-item-custody:v1';
export const platformBootstrapDecisionLeaseName = 'openpc:platform-bootstrap-maker:v1';
export const platformBootstrapMakerLeaseName = 'openpc:platform-bootstrap-maker:v1';
export const initialPlatformLeaseName = 'openpc:initial-platform-custody:v1';
export const credentialReplacementLeaseName = 'openpc:credential-replacement-custody:v1';
export const initialAuthenticatorLeaseName = 'openpc:initial-authenticator-custody:v1';
export const renewalPolicyLeaseName = 'openpc:workload-renewal-policy-custody:v2';
export const directoryDecisionLeaseName = 'openpc:directory-decision-custody:v2';
export const directoryMakerLeaseName = 'openpc:directory-maker-custody:v2';
export const recoveryDecisionLeaseName = 'openpc:recovery-decision-custody:v2';
export const recoveryMakerLeaseName = 'openpc:recovery-maker-custody:v2';
export const platformRecoveryCeremonyLeaseName = 'openpc:platform-recovery-ceremony:v2';
export const runtimeAuthorityLeaseName = 'openpc:runtime-authority-custody:v1';

export function useRuntimeAuthorityLease() {
  return useAuthoringLease(runtimeAuthorityLeaseName);
}

export function usePlatformRecoveryCeremonyLease() {
  return useAuthoringLease(platformRecoveryCeremonyLeaseName);
}

export function useRecoveryMakerLease() {
  return useAuthoringLease(recoveryMakerLeaseName);
}

export function useRecoveryDecisionLease() {
  return useAuthoringLease(recoveryDecisionLeaseName);
}

export function useDirectoryMakerLease() {
  return useAuthoringLease(directoryMakerLeaseName);
}

export function useDirectoryDecisionLease() {
  return useAuthoringLease(directoryDecisionLeaseName);
}

export function useRenewalPolicyLease() {
  return useAuthoringLease(renewalPolicyLeaseName);
}

export function useCredentialReplacementLease() {
  return useAuthoringLease(credentialReplacementLeaseName);
}

export function useInitialAuthenticatorLease() {
  return useAuthoringLease(initialAuthenticatorLeaseName);
}

export function useInitialPlatformLease() {
  return useAuthoringLease(initialPlatformLeaseName);
}

export function useEventAuthoringLease() {
  return useAuthoringLease(eventAuthoringLeaseName);
}

export function useFactAdmissionLease() {
  return useAuthoringLease(factAdmissionLeaseName);
}

export function useReaderAdmissionLease() {
  return useAuthoringLease(readerAdmissionLeaseName);
}

export function usePolicyReleaseLease(enabled = true) {
  return useAuthoringLease(policyReleaseLeaseName, enabled);
}

export function usePolicyComposerLease() {
  return useAuthoringLease(policyComposerLeaseName);
}

export function useRoleApprovalLease() {
  return useAuthoringLease(roleApprovalLeaseName);
}

export function useParticipantEnvelopeLease() {
  return useAuthoringLease(participantEnvelopeLeaseName);
}

export function useParticipantApprovalLease(
  family: 'group' | 'invitation' | 'principal' | 'workload',
) {
  return useAuthoringLease(
    family === 'group'
      ? groupApprovalLeaseName
      : family === 'invitation'
        ? invitationApprovalLeaseName
        : family === 'principal'
          ? principalApprovalLeaseName
          : workloadApprovalLeaseName,
  );
}

export function useSessionChangeLease(enabled = true) {
  return useAuthoringLease(sessionChangeLeaseName, enabled);
}

export function usePlatformEnvelopeMakerLease() {
  return useAuthoringLease(platformEnvelopeMakerLeaseName);
}

export function useFirstAdministratorLease() {
  return useAuthoringLease(firstAdministratorLeaseName);
}

export function useDeploymentLease() {
  return useAuthoringLease(deploymentLeaseName);
}
export function useDeploymentAndPolicyLease(policy: boolean) {
  const deployment = useDeploymentLease();
  const lifecycle = usePolicyReleaseLease(policy);
  const isHeld = useCallback(
    () => deployment.isHeld() && lifecycle.isHeld(),
    [deployment.isHeld, lifecycle.isHeld],
  );
  const retry = useCallback(() => {
    deployment.retry();
    if (policy) lifecycle.retry();
  }, [deployment.retry, lifecycle.retry, policy]);
  const state =
    deployment.state === 'unavailable' || lifecycle.state === 'unavailable'
      ? 'unavailable'
      : deployment.state === 'busy' || lifecycle.state === 'busy'
        ? 'busy'
        : deployment.state === 'held' && lifecycle.state === 'held'
          ? 'held'
          : 'checking';
  return { state, isHeld, retry } as const;
}

export function useContractRegistrationLease() {
  return useAuthoringLease(contractRegistrationLeaseName);
}

export function useEndpointLease() {
  return useAuthoringLease(endpointLeaseName);
}

export function useNotificationLease() {
  return useAuthoringLease(notificationLeaseName);
}

export function useWorkItemLease() {
  return useAuthoringLease(workItemLeaseName);
}

export function usePlatformBootstrapDecisionLease() {
  return useAuthoringLease(platformBootstrapDecisionLeaseName);
}

export function usePlatformBootstrapMakerLease(enabled = true) {
  return useAuthoringLease(platformBootstrapMakerLeaseName, enabled);
}

export function usePlatformEnvelopeDecisionLease() {
  return useAuthoringLease(platformEnvelopeDecisionLeaseName);
}

export function usePlatformAuthorityProofLease(enabled = true) {
  return useAuthoringLease(platformAuthorityProofLeaseName, enabled);
}

export function usePrivacyExplorerLease() {
  return useAuthoringLease(privacyExplorerLeaseName);
}

export function useGrantWorkflowLease() {
  return useAuthoringLease(grantWorkflowLeaseName);
}

function useAuthoringLease(name: string, enabled = true) {
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<'checking' | 'held' | 'busy' | 'unavailable'>('checking');
  const held = useRef(false);
  useEffect(() => {
    let active = true;
    let release: (() => void) | undefined;
    let retryTimer: ReturnType<typeof setTimeout> | undefined;
    held.current = !enabled;
    if (!enabled) {
      setState('held');
      return () => {
        active = false;
        held.current = false;
      };
    }
    setState('checking');
    if (!navigator.locks) {
      setState('unavailable');
      return () => {
        active = false;
      };
    }
    void navigator.locks
      .request(name, { ifAvailable: true }, async (lock) => {
        if (!active) return;
        if (!lock) {
          setState('busy');
          retryTimer = setTimeout(() => {
            if (active) setAttempt((value) => value + 1);
          }, 1000);
          return;
        }
        held.current = true;
        setState('held');
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      })
      .catch(() => {
        if (active) setState('unavailable');
      });
    return () => {
      active = false;
      held.current = false;
      if (retryTimer) clearTimeout(retryTimer);
      release?.();
    };
  }, [attempt, name, enabled]);
  const isHeld = useCallback(() => held.current, []);
  const retry = useCallback(() => setAttempt((value) => value + 1), []);
  return { state, isHeld, retry };
}
