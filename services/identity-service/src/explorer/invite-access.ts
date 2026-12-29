import type { Pool, PoolClient } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { lockAuthorityFence } from '../db/authority-fence.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from '../domain/local-operation-id.js';
import type { VerifiedOidcIdentity } from '../domain/trust-adapter.js';
import { explorerFlowToken } from './flow-custody.js';
import { WalletInviteStage, type WalletInviteTicket } from './invite-custody.js';
import { readActiveExplorerMember } from './membership-readiness.js';
import type { ObserveExplorerTarget } from './target-observation.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import { readExplorerOidcCandidates, type ExplorerOidcCandidate } from './oidc-memberships.js';
import type { ExplorerRegistration } from './registration.js';
import { readExplorerWalletInvitationForInvitee } from './wallet-invitation-store.js';

type SelectedInvite = Extract<WalletInviteTicket, { stage: typeof WalletInviteStage.VerifyWallet }>;
type ProviderInvite = Extract<WalletInviteTicket, { stage: typeof WalletInviteStage.Provider }>;
type Target = ExplorerRegistration['participants'][number];
type Candidate = Pick<
  ExplorerOidcCandidate,
  'identity_subject_id' | 'principal_id' | 'credential_id' | 'credential_revision'
>;

async function readScopedInvitation(
  client: PoolClient,
  registration: ExplorerRegistration,
  scope: Target,
  candidate: Candidate,
  tokenDigest: Buffer,
  verifyRelease: RetainedModuleReleaseVerifier,
) {
  if (!(await readActiveExplorerMember(client, candidate, scope, registration))) return undefined;
  await lockAuthorityFence(client, scope.participant_id, {
    participant: [{ id: scope.participant_id }],
    privacy_domain: [{ id: scope.privacy_domain_id }],
    principal: [{ id: candidate.principal_id }],
    credential: [{ id: candidate.credential_id }],
  });
  if (!(await readActiveExplorerMember(client, candidate, scope, registration))) return undefined;
  const active = await readExplorerInstallation(client, registration, scope, verifyRelease);
  if (active.status !== ExplorerModuleAvailability.VerifiedInstallation) return undefined;
  const owner = {
    participantId: scope.participant_id,
    privacyDomainId: scope.privacy_domain_id,
    principalId: candidate.principal_id,
    identitySubjectId: candidate.identity_subject_id,
    chainId: registration.chain_id,
    installationBinding: active.binding,
  };
  const invitation = await readExplorerWalletInvitationForInvitee(client, owner, tokenDigest);
  return invitation && { invitation, owner };
}

export interface WalletInviteAccessOwners {
  readonly pool: Pool;
  readonly verifyRelease: RetainedModuleReleaseVerifier;
  readonly readServingTarget: ObserveExplorerTarget;
}

async function matchingTarget(
  owners: WalletInviteAccessOwners,
  registration: ExplorerRegistration,
  scope: Target,
  binding: Buffer,
  viewer: Candidate,
) {
  const observed = await owners.readServingTarget(registration, {
    ...scope,
    identity_subject_id: viewer.identity_subject_id,
    principal_id: viewer.principal_id,
    explorer_binding: binding,
  });
  return !!(
    observed &&
    observed.participantId === scope.participant_id &&
    observed.privacyDomainId === scope.privacy_domain_id &&
    observed.targetId === scope.target_id &&
    observed.identitySubjectId === viewer.identity_subject_id &&
    observed.principalId === viewer.principal_id &&
    observed.chainId === registration.chain_id &&
    observed.genesisHash === registration.genesis_hash &&
    observed.installationBinding.equals(binding) &&
    observed.validUntil.getTime() > Date.now()
  );
}

/** Resolve the invite's owner across supported memberships after provider
 * authentication. The newest membership and any existing OpenOS login are
 * irrelevant to this independent wallet setup.
 */
export async function completeWalletInviteProvider(
  owners: WalletInviteAccessOwners,
  registration: ExplorerRegistration,
  ticket: ProviderInvite,
  identity: VerifiedOidcIdentity,
): Promise<SelectedInvite | undefined> {
  const candidates = await runScopedTransaction(
    owners.pool,
    { actionIntentId: onboardingActions.createSession },
    localOperationId,
    (client) => readExplorerOidcCandidates(client, identity, registration),
  );
  let selected: SelectedInvite | undefined;
  for (const candidate of candidates) {
    if (candidate.conflicting) continue;
    const scope = registration.participants.find(
      (entry) => entry.participant_id === candidate.participant_id,
    );
    if (!scope) continue;
    const match = await runScopedTransaction(
      owners.pool,
      {
        participantId: scope.participant_id,
        privacyDomainId: scope.privacy_domain_id,
        actionIntentId: onboardingActions.createSession,
      },
      localOperationId,
      (client) =>
        readScopedInvitation(
          client,
          registration,
          scope,
          candidate,
          Buffer.from(ticket.tokenDigest, 'base64url'),
          owners.verifyRelease,
        ),
    );
    if (!match) continue;
    if (
      selected ||
      !(await matchingTarget(
        owners,
        registration,
        scope,
        match.owner.installationBinding,
        candidate,
      ))
    ) {
      return undefined;
    }
    selected = {
      stage: WalletInviteStage.VerifyWallet,
      flowId: ticket.flowId,
      tokenDigest: ticket.tokenDigest,
      invitationId: match.invitation.invitation_id,
      participantId: scope.participant_id,
      privacyDomainId: scope.privacy_domain_id,
      targetId: scope.target_id,
      principalId: candidate.principal_id,
      identitySubjectId: candidate.identity_subject_id,
      credentialId: candidate.credential_id,
      credentialRevision: candidate.credential_revision,
      installationBinding: match.owner.installationBinding.toString('base64url'),
      csrfToken: explorerFlowToken(),
      expiresAt: Math.min(
        ticket.expiresAt,
        identity.expiresAt.getTime(),
        match.invitation.expires_at.getTime(),
      ),
    };
  }
  return selected;
}

export async function useSelectedWalletInvite<T>(
  owners: WalletInviteAccessOwners,
  registration: ExplorerRegistration,
  ticket: SelectedInvite,
  use: (
    client: PoolClient,
    current: NonNullable<Awaited<ReturnType<typeof readScopedInvitation>>>,
  ) => Promise<T>,
): Promise<T | undefined> {
  const scope = registration.participants.find(
    (entry) =>
      entry.participant_id === ticket.participantId &&
      entry.privacy_domain_id === ticket.privacyDomainId &&
      entry.target_id === ticket.targetId,
  );
  const candidate = {
    identity_subject_id: ticket.identitySubjectId,
    principal_id: ticket.principalId,
    credential_id: ticket.credentialId,
    credential_revision: ticket.credentialRevision,
  };
  if (
    !scope ||
    ticket.expiresAt <= Date.now() ||
    !(await matchingTarget(
      owners,
      registration,
      scope,
      Buffer.from(ticket.installationBinding, 'base64url'),
      candidate,
    ))
  )
    return undefined;
  return runScopedTransaction(
    owners.pool,
    {
      participantId: scope.participant_id,
      privacyDomainId: scope.privacy_domain_id,
      actionIntentId: onboardingActions.createSession,
    },
    localOperationId,
    async (client) => {
      const current = await readScopedInvitation(
        client,
        registration,
        scope,
        candidate,
        Buffer.from(ticket.tokenDigest, 'base64url'),
        owners.verifyRelease,
      );
      if (
        !current ||
        current.invitation.invitation_id !== ticket.invitationId ||
        current.owner.installationBinding.toString('base64url') !== ticket.installationBinding ||
        ticket.expiresAt <= Date.now()
      ) {
        return undefined;
      }
      return use(client, current);
    },
  );
}
