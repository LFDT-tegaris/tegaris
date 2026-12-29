import { readScopedIdentityPublicationVersion } from '../db/runtime-publication/reads.js';
import { ExplorerInstallationStatus as Status } from '../../../../packages/security-kernel/src/explorer-installation-status.js';
import type { BoundAuthority } from '../db/authority-fence.js';
import type { AuthenticatedIdentityActor, IdentityKernel } from '../domain/identity-kernel.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import { explorerAdminScope, type ExplorerWalletAdminSettings } from './wallet-admin-service.js';

export async function readExplorerInstallationStatus(
  kernel: IdentityKernel,
  actor: AuthenticatedIdentityActor,
  authority: BoundAuthority,
  settings: ExplorerWalletAdminSettings | undefined,
) {
  if (!settings) return { status: Status.Unknown };
  const scope = explorerAdminScope(settings, actor.participantId, authority.privacyDomainId);
  if (!scope) return { status: Status.Unknown };
  const { registration, verifyRelease } = settings;
  const readCommitted = () =>
    kernel.explorerWalletWorkbench(actor, authority, (client) =>
      readExplorerInstallation(client, registration, scope, verifyRelease),
    );
  const committed = await readCommitted();
  const scopeFields = {
    ...scope,
    chain_id: registration.chain_id,
    scope_id: registration.scope_id,
  };
  if (
    committed.status === ExplorerModuleAvailability.Absent ||
    committed.status === ExplorerModuleAvailability.Inactive
  ) {
    return { ...scopeFields, status: Status.Inactive };
  }
  if (committed.status !== ExplorerModuleAvailability.VerifiedInstallation) {
    return { ...scopeFields, status: Status.Unknown };
  }
  const applied = await settings.observeInstallation(registration, scope);
  const { current, identity } = await kernel.explorerWalletWorkbench(
    actor,
    authority,
    async (client) => ({
      current: await readExplorerInstallation(client, registration, scope, verifyRelease),
      identity: await readScopedIdentityPublicationVersion(
        client,
        scope.participant_id,
        scope.privacy_domain_id,
        scope.target_id,
      ),
    }),
  );
  if (
    current.status !== ExplorerModuleAvailability.VerifiedInstallation ||
    !current.binding.equals(committed.binding) ||
    current.committedAt.getTime() !== committed.committedAt.getTime()
  ) {
    return { ...scopeFields, status: Status.Unknown };
  }
  const expected = current.binding.toString('base64url');
  const fresh = applied && applied.valid_until_ms > Date.now() ? applied : undefined;
  return {
    ...scopeFields,
    status: !fresh
      ? Status.Unknown
      : fresh.explorer_binding === expected
        ? Status.Applied
        : Status.Awaiting,
    committed: { version: expected, at: current.committedAt.toISOString() },
    identity: identity
      ? {
          published_version: identity.digest,
          published_at: identity.publishedAt.toISOString(),
          current_at_target: fresh ? fresh.identity_snapshot_digest === identity.digest : undefined,
        }
      : undefined,
    applied: fresh
      ? {
          version: fresh.explorer_binding,
          at: new Date(fresh.activated_at_ms).toISOString(),
          generation: fresh.capsule_generation,
          identity_snapshot_digest: fresh.identity_snapshot_digest,
          valid_until_ms: fresh.valid_until_ms,
        }
      : undefined,
  };
}
