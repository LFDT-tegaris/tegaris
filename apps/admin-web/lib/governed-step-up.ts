'use client';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import type { SimulationActor } from './event-simulation';

export const governedMakerVerificationKey = 'openpc:governed-maker-verification:v1';
export const governedDecisionVerificationKey = 'openpc:governed-decision-verification:v1';
export const moduleUpgradeVerificationKey = 'openpc:module-upgrade-verification:v1';
const verificationLeaseName = 'openpc:governed-verification-custody:v1';
const platformVerificationOriginals = [
  'openpc:foundation-policy-confirmation-original:v1',
  'openpc:platform-invitation-verification-original:v1',
  'openpc:platform-handoff-verification-original:v1',
  'openpc:platform-authority-proof-original:v1',
];
const platformAssignmentKey = 'openpc:platform-handoff-assignment-original:v1';
function platformAssignmentVerificationPresent() {
  const raw = localStorage.getItem(platformAssignmentKey);
  if (raw === null) return false;
  try {
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== 'object' || Array.isArray(value)) return true;
    if ('binding' in value || 'challengeDigest' in value) return true;
    if (
      'actor' in value &&
      'phase' in value &&
      typeof value.phase === 'string' &&
      ['REVIEWED', 'SUBMITTING', 'REQUESTED', 'COMMITTING', 'COMPLETE'].includes(value.phase) &&
      'review' in value &&
      'selection' in value
    )
      return false;
    if (
      'actor' in value &&
      'original' in value &&
      value.original &&
      typeof value.original === 'object'
    )
      return false;
    return true;
  } catch {
    return true;
  }
}
export function sessionChangePending() {
  try {
    return localStorage.getItem('openpc:session-change-attempt:v1') !== null;
  } catch {
    return true;
  }
}
const changedEvent = 'openpc:governed-maker-verification-changed';
export function governedMakerVerificationPresent(except?: string) {
  try {
    return (
      localStorage.getItem(governedMakerVerificationKey) !== null ||
      otherGovernedVerificationPresent(governedMakerVerificationKey, except)
    );
  } catch {
    return true;
  }
}
export function otherGovernedVerificationPresent(ownKey: string, except?: string) {
  try {
    return (
      [
        governedMakerVerificationKey,
        governedDecisionVerificationKey,
        moduleUpgradeVerificationKey,
        ...platformVerificationOriginals,
      ].some((key) => key !== ownKey && key !== except && localStorage.getItem(key) !== null) ||
      (ownKey !== platformAssignmentKey &&
        except !== platformAssignmentKey &&
        platformAssignmentVerificationPresent())
    );
  } catch {
    return true;
  }
}
export async function withGovernedVerificationLease<T>(work: () => Promise<T>): Promise<T> {
  if (!navigator.locks) throw Error('Verification coordination unavailable');
  return navigator.locks.request(verificationLeaseName, { ifAvailable: true }, async (lock) => {
    if (!lock) throw Error('Another verification is in progress');
    return work();
  });
}
export function notifyGovernedVerificationChange() {
  window.dispatchEvent(new Event(changedEvent));
}
export function onGovernedMakerVerificationChange(callback: () => void) {
  window.addEventListener(changedEvent, callback);
  window.addEventListener('storage', callback);
  return () => {
    window.removeEventListener(changedEvent, callback);
    window.removeEventListener('storage', callback);
  };
}
export async function performGovernedMakerStepUp({
  actor,
  originalRef,
  candidateDigest,
  step,
  isCurrent,
  verifyCurrent,
  signal,
  scope,
}: {
  actor: SimulationActor | Omit<SimulationActor, 'privacyDomainId'> | readonly (string | null)[];
  originalRef: string;
  candidateDigest: string;
  step: {
    actionIntentId: string;
    actionIntentDigest: string;
    resourceId?: string;
    resourceDigest?: string;
  };
  isCurrent: () => boolean;
  verifyCurrent: () => Promise<void>;
  signal?: AbortSignal;
  scope?: Record<string, string>;
}) {
  return withGovernedVerificationLease(async () => {
    if (governedMakerVerificationPresent() || !isCurrent() || sessionChangePending())
      throw Error('Original verification exists');
    if (!!step.resourceId !== !!step.resourceDigest) throw Error('Verification binding incomplete');
    const binding =
      step.resourceId && step.resourceDigest
        ? { resourceId: step.resourceId, resourceDigest: step.resourceDigest }
        : undefined;
    let marker: string | undefined;
    await performWebAuthnStepUp({ ...step, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, binding, {
      isCurrent,
      signal,
      beforeVerification: async (challenge) => {
        if (governedMakerVerificationPresent() || !isCurrent() || sessionChangePending())
          throw Error('Original changed');
        const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(challenge));
        marker = JSON.stringify({
          actor,
          originalRef,
          candidateDigest,
          binding: step,
          ...(scope ? { scope } : {}),
          challengeDigest: `sha256:${Array.from(new Uint8Array(bytes))
            .map((x) => x.toString(16).padStart(2, '0'))
            .join('')}`,
        });
        if (governedMakerVerificationPresent() || !isCurrent() || sessionChangePending())
          throw Error('Original changed');
        localStorage.setItem(governedMakerVerificationKey, marker);
        if (localStorage.getItem(governedMakerVerificationKey) !== marker)
          throw Error('Verification not retained');
        notifyGovernedVerificationChange();
      },
    });
    await verifyCurrent();
    if (
      !isCurrent() ||
      sessionChangePending() ||
      !marker ||
      localStorage.getItem(governedMakerVerificationKey) !== marker
    )
      throw Error('Original verification changed');
    localStorage.removeItem(governedMakerVerificationKey);
    if (localStorage.getItem(governedMakerVerificationKey) !== null)
      throw Error('Original verification retained');
    notifyGovernedVerificationChange();
  });
}
