import type { PoolClient } from 'pg';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { lockAuthorityFence } from '../db/authority-fence.js';
import { ExplorerConfirmation } from './confirm-login.js';
import type { readExplorerConfirmationContext } from './flow-store.js';
import { readActiveExplorerMember } from './membership-readiness.js';
import type { ExplorerObservationScope, ExplorerTargetReadback } from './target-observation.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import type { ExplorerRegistration } from './registration.js';
import { ExplorerSessionEligibility, type ExplorerSessionOwners } from './session-service.js';
import { readExplorerWalletBindings } from './wallet-access-store.js';

export interface ExplorerAccessContext extends ExplorerObservationScope {
  readonly credential_id: string;
  readonly credential_revision: string;
}

const checkedAccess = 'checked';

type ConfirmContext = NonNullable<Awaited<ReturnType<typeof readExplorerConfirmationContext>>>;

export function explorerCurrentAccess(verifyRelease: RetainedModuleReleaseVerifier) {
  const evaluate = async (
    client: PoolClient,
    registration: ExplorerRegistration,
    context: ExplorerAccessContext,
    target: ExplorerTargetReadback | undefined,
  ) => {
    const scope = registration.participants.find(
      (entry) =>
        entry.participant_id === context.participant_id &&
        entry.privacy_domain_id === context.privacy_domain_id &&
        entry.target_id === context.target_id,
    );
    if (!scope || !(await readActiveExplorerMember(client, context, scope, registration))) {
      return { status: ExplorerSessionEligibility.Ended } as const;
    }
    await lockAuthorityFence(client, context.participant_id, {
      participant: [{ id: context.participant_id }],
      privacy_domain: [{ id: context.privacy_domain_id }],
      principal: [{ id: context.principal_id }],
      credential: [{ id: context.credential_id }],
    });
    const member = await readActiveExplorerMember(client, context, scope, registration);
    if (!member) return { status: ExplorerSessionEligibility.Ended } as const;
    const installation = await readExplorerInstallation(client, registration, scope, verifyRelease);
    switch (installation.status) {
      case ExplorerModuleAvailability.Absent:
      case ExplorerModuleAvailability.Inactive:
        return { status: ExplorerSessionEligibility.Ended } as const;
      case ExplorerModuleAvailability.Unavailable:
        return { status: ExplorerSessionEligibility.Unavailable } as const;
    }
    if (!installation.binding.equals(context.explorer_binding)) {
      return { status: ExplorerSessionEligibility.Ended } as const;
    }
    if (
      !target ||
      target.targetId !== context.target_id ||
      target.participantId !== context.participant_id ||
      target.privacyDomainId !== context.privacy_domain_id ||
      target.principalId !== context.principal_id ||
      target.identitySubjectId !== context.identity_subject_id ||
      target.chainId !== registration.chain_id ||
      target.genesisHash !== registration.genesis_hash ||
      !target.installationBinding.equals(installation.binding) ||
      !(target.validUntil.getTime() > Date.now())
    ) {
      return { status: ExplorerSessionEligibility.Unavailable } as const;
    }
    const wallets = await readExplorerWalletBindings(client, {
      participantId: context.participant_id,
      privacyDomainId: context.privacy_domain_id,
      principalId: context.principal_id,
      identitySubjectId: context.identity_subject_id,
      chainId: registration.chain_id,
      installationBinding: installation.binding,
    });
    const approved = wallets.filter((wallet) => wallet.verified);
    const active = approved.some(
      (wallet) => target.activeWallets.get(wallet.binding_id) === wallet.binding_epoch,
    );
    const validUntil =
      member.valid_until && member.valid_until < target.validUntil
        ? member.valid_until
        : target.validUntil;
    return {
      status: checkedAccess as typeof checkedAccess,
      active,
      awaitingActivation: !active && approved.length > 0,
      activeWallets: target.activeWallets,
      binding: installation.binding,
      displayName: member.display_name,
      validUntil,
    };
  };

  const readCurrentViewer: ExplorerSessionOwners['readCurrentViewer'] = async (
    client,
    registration,
    context,
    target,
  ) => {
    const result = await evaluate(client, registration, context, target);
    if (result.status !== checkedAccess) return result;
    if (result.awaitingActivation) return { status: ExplorerSessionEligibility.Unavailable };
    if (!result.active) return { status: ExplorerSessionEligibility.WalletRequired };
    return {
      status: ExplorerSessionEligibility.Current,
      binding: result.binding,
      displayName: result.displayName,
      validUntil: result.validUntil,
    };
  };

  return {
    readCurrentViewer,
    async confirm(
      client: PoolClient,
      registration: ExplorerRegistration,
      context: ConfirmContext,
      target: ExplorerTargetReadback | undefined,
    ) {
      const result = await evaluate(client, registration, context, target);
      if (result.status === ExplorerSessionEligibility.Ended) return ExplorerConfirmation.Invalid;
      if (result.status === ExplorerSessionEligibility.Unavailable) {
        return ExplorerConfirmation.Unavailable;
      }
      return result.active ? ExplorerConfirmation.Authorized : ExplorerConfirmation.WalletRequired;
    },
    async resume(
      client: PoolClient,
      registration: ExplorerRegistration,
      context: ExplorerAccessContext,
      target: ExplorerTargetReadback | undefined,
    ) {
      const result = await evaluate(client, registration, context, target);
      return result.status === checkedAccess
        ? { displayName: result.displayName, walletReady: result.active }
        : undefined;
    },
    async walletSetup(
      client: PoolClient,
      registration: ExplorerRegistration,
      context: ConfirmContext,
      target: ExplorerTargetReadback | undefined,
    ) {
      const result = await evaluate(client, registration, context, target);
      return result.status === checkedAccess ? { activeWallets: result.activeWallets } : undefined;
    },
  };
}
