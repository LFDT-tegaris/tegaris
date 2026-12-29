import type { BoundAuthority } from '../db/authority-fence.js';
import type { AuthenticatedIdentityActor, IdentityKernel } from '../domain/identity-kernel.js';
import { issueExplorerWalletInvitation } from './wallet-invitation-store.js';
import type { PoolClient } from 'pg';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import type { ExplorerRegistration } from './registration.js';
import type { ObserveExplorerInstallation, ObserveExplorerTarget } from './target-observation.js';

export interface ExplorerWalletAdminSettings {
  readonly registration: ExplorerRegistration;
  readonly browserOrigin: string;
  readonly verifyRelease: RetainedModuleReleaseVerifier;
  readonly observeTarget: ObserveExplorerTarget;
  readonly observeInstallation: ObserveExplorerInstallation;
}

export function explorerAdminScope(
  settings: ExplorerWalletAdminSettings,
  participantId: string,
  privacyDomainId: string,
) {
  return settings.registration.participants.find(
    (scope) =>
      scope.participant_id === participantId && scope.privacy_domain_id === privacyDomainId,
  );
}

export async function readExplorerAdminInstallation(
  client: PoolClient,
  settings: ExplorerWalletAdminSettings,
  participantId: string,
  privacyDomainId: string,
) {
  const scope = explorerAdminScope(settings, participantId, privacyDomainId);
  if (!scope) return undefined;
  const module = await readExplorerInstallation(
    client,
    settings.registration,
    scope,
    settings.verifyRelease,
  );
  if (module.status !== ExplorerModuleAvailability.VerifiedInstallation) return undefined;
  return {
    participantId,
    privacyDomainId,
    targetId: scope.target_id,
    chainId: settings.registration.chain_id,
    installationBinding: module.binding,
  };
}

export async function readExplorerAdminBindingOwner(
  client: PoolClient,
  scope: NonNullable<Awaited<ReturnType<typeof readExplorerAdminInstallation>>>,
  bindingId: string,
) {
  const rows = await client.query<{ principal_id: string; identity_subject_id: string }>(
    `select m.membership_id as principal_id, m.identity_subject_id
     from control.wallet_binding w
       join control.participant_membership m on m.participant_id = w.participant_id
         and m.membership_id = w.subject_id
       join control.principal p on p.participant_id = w.participant_id and p.principal_id = w.subject_id
     where w.participant_id = $1 and w.privacy_domain_id = $2 and w.chain_id = $3
       and w.wallet_binding_id = $4 and w.state = 'ACTIVE'
       and p.kind = 'USER' and p.state = 'ACTIVE' limit 2`,
    [scope.participantId, scope.privacyDomainId, scope.chainId, bindingId],
  );
  const viewer = rows.rows.length === 1 ? rows.rows[0] : undefined;
  return viewer
    ? { ...scope, principalId: viewer.principal_id, identitySubjectId: viewer.identity_subject_id }
    : undefined;
}

export async function issueAdminExplorerWalletInvitation(
  kernel: IdentityKernel,
  actor: AuthenticatedIdentityActor,
  authority: BoundAuthority,
  settings: ExplorerWalletAdminSettings,
  bindingId: string,
) {
  const candidate = await kernel.explorerWalletWorkbench(
    actor,
    authority,
    async (client) => {
      const scope = await readExplorerAdminInstallation(
        client,
        settings,
        actor.participantId,
        authority.privacyDomainId,
      );
      return scope && readExplorerAdminBindingOwner(client, scope, bindingId);
    },
    true,
  );
  if (!candidate) return { status: 404 } as const;
  const observation = await settings.observeTarget(settings.registration, {
    participant_id: candidate.participantId,
    privacy_domain_id: candidate.privacyDomainId,
    target_id: candidate.targetId,
    principal_id: candidate.principalId,
    identity_subject_id: candidate.identitySubjectId,
    explorer_binding: candidate.installationBinding,
  });
  if (!observation) return { status: 503 } as const;
  const link = await kernel.explorerWalletWorkbench(
    actor,
    authority,
    async (client) => {
      const scope = await readExplorerAdminInstallation(
        client,
        settings,
        actor.participantId,
        authority.privacyDomainId,
      );
      if (
        !scope ||
        !scope.installationBinding.equals(observation.installationBinding) ||
        !(observation.validUntil.getTime() > Date.now())
      )
        return undefined;
      const current = await readExplorerAdminBindingOwner(client, scope, bindingId);
      if (
        !current ||
        current.principalId !== observation.principalId ||
        current.identitySubjectId !== observation.identitySubjectId
      )
        return undefined;
      return issueExplorerWalletInvitation(client, current, {
        bindingId,
        administratorPrincipalId: actor.principalId,
        approvedBrowserOrigin: settings.browserOrigin,
      });
    },
    true,
  );
  return link ? ({ status: 201, link } as const) : ({ status: 503 } as const);
}
