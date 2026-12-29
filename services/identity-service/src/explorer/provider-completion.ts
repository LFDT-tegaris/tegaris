import type { Pool } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from '../domain/local-operation-id.js';
import type { VerifiedOidcIdentity } from '../domain/trust-adapter.js';
import { bindVerifiedExplorerLogin } from './flow-store.js';
import { resolveExplorerMembershipReadiness } from './membership-readiness.js';
import type { ObserveExplorerTarget } from './target-observation.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import {
  ExplorerMembershipStatus,
  readExplorerOidcCandidates,
  selectExplorerOidcMembership,
} from './oidc-memberships.js';
import type { ClaimedProviderCode } from './provider-flow.js';
import type { ExplorerRegistration } from './registration.js';

export async function completeExplorerProvider(
  pool: Pool,
  registration: ExplorerRegistration,
  claim: ClaimedProviderCode,
  identity: VerifiedOidcIdentity,
  verifyRelease: RetainedModuleReleaseVerifier,
  readServingTarget: ObserveExplorerTarget,
): Promise<boolean> {
  const candidates = await runScopedTransaction(
    pool,
    { actionIntentId: onboardingActions.createSession },
    localOperationId,
    (client) => readExplorerOidcCandidates(client, identity, registration),
  );
  const selection = await selectExplorerOidcMembership(
    candidates,
    registration,
    (candidate, scope) =>
      resolveExplorerMembershipReadiness(
        pool,
        registration,
        candidate,
        scope,
        verifyRelease,
        readServingTarget,
      ),
  );
  if (selection.status === ExplorerMembershipStatus.Unavailable)
    throw new Error('Explorer selected scope unavailable');
  if (selection.status !== ExplorerMembershipStatus.Ready || !('candidate' in selection))
    return false;
  const { scope, binding, candidate } = selection;
  return runScopedTransaction(
    pool,
    {
      participantId: scope.participant_id,
      privacyDomainId: scope.privacy_domain_id,
      actionIntentId: onboardingActions.createSession,
    },
    localOperationId,
    async (client) => {
      const module = await readExplorerInstallation(client, registration, scope, verifyRelease);
      if (
        module.status !== ExplorerModuleAvailability.VerifiedInstallation ||
        !module.binding.equals(binding)
      )
        return false;
      return bindVerifiedExplorerLogin(client, registration, {
        ...claim.browser,
        loginRef: localOperationId(),
        identitySubjectId: candidate.identity_subject_id,
        participantId: scope.participant_id,
        principalId: candidate.principal_id,
        privacyDomainId: scope.privacy_domain_id,
        targetId: scope.target_id,
        explorerBinding: binding,
        credentialId: candidate.credential_id,
        credentialRevision: candidate.credential_revision,
        authenticationExpiresAt: identity.expiresAt,
      });
    },
  );
}
