import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { IdentityKernelError } from './identity-errors.js';
import type { InitialParticipantGrantVerifier } from './initial-participant-authority-verifier.js';
import type { IdentityRuntimeVerifier } from './identity-runtime-crypto.js';
import { readInitialEnrollmentProvenance } from './initial-webauthn-provenance.js';
import { hasParticipantWorkbenchAccess } from './participant-workbench-access.js';

export const maximumAuthenticationAgeMs = 5 * 60 * 1000;

/** Admission to first enrollment is identity evidence, never a business grant. */
export async function assertInitialAdministratorEnrollment(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  identityVerifier: IdentityRuntimeVerifier,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    sessionId: string;
    oidcAuthenticatedAt: Date | null;
    now: Date;
  },
): Promise<string> {
  const authenticatedAt = input.oidcAuthenticatedAt?.getTime();
  if (
    authenticatedAt === undefined ||
    !Number.isFinite(authenticatedAt) ||
    authenticatedAt > input.now.getTime() ||
    input.now.getTime() - authenticatedAt > maximumAuthenticationAgeMs
  )
    throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
  if (!(await hasParticipantWorkbenchAccess(client, verifier, input)))
    throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
  return readInitialEnrollmentProvenance(
    client,
    input.participantId,
    input.principalId,
    input.sessionId,
    input.privacyDomainId,
    identityVerifier,
  );
}
