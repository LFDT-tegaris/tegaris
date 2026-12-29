import { registerExplorerUiSettings } from './ui-settings-route.js';
import { ExplorerLoginStep } from '../../../../packages/security-kernel/src/explorer-login-steps.js';
import Fastify, { LogController } from 'fastify';
import type { Pool } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from '../domain/local-operation-id.js';
import type { LocalWorkloadMtlsOptions } from '../domain/local-workload-mtls.js';
import type { OidcClientConfiguration } from '../domain/oidc-authorization.js';
import type { OidcIdentityProofAdapter } from '../domain/trust-adapter.js';
import { explorerCurrentAccess } from './current-access.js';
import type { explorerFlowStateCustody } from './flow-custody.js';
import type { explorerInviteCustody } from './invite-custody.js';
import { registerExplorerInviteRoutes } from './invite-routes.js';
import { registerExplorerLoginFlowRoutes } from './login-routes.js';
import {
  createExplorerTargetObserver,
  type ResolveExplorerTargetTransport,
} from './target-observation.js';
import { explorerRequestBytes } from './private-http.js';
import { completeExplorerProvider } from './provider-completion.js';
import type { ExplorerRegistration } from './registration.js';
import { registerExplorerSessionRoutes } from './session-routes.js';
import type { createExplorerViewerProofSigner } from './viewer-proof.js';
import type { explorerWalletMessageCustody } from './wallet-message-custody.js';
import { registerExplorerWalletRoutes } from './wallet-routes.js';

interface ExplorerIdentitySettings {
  readonly registration: ExplorerRegistration;
  readonly stateCustody: ReturnType<typeof explorerFlowStateCustody>;
  readonly inviteCustody: ReturnType<typeof explorerInviteCustody>;
  readonly walletCustody: ReturnType<typeof explorerWalletMessageCustody>;
  readonly sign: ReturnType<typeof createExplorerViewerProofSigner>;
  readonly browserOrigin: string;
}

export interface ExplorerIdentityListenerOwners {
  readonly pool: Pool;
  readonly tls: LocalWorkloadMtlsOptions;
  readonly verifyRelease: RetainedModuleReleaseVerifier;
  readonly provider: {
    readonly configuration: OidcClientConfiguration;
    readonly authorizationEndpoint: string;
    readonly adapter: OidcIdentityProofAdapter;
  };
  // The deployment owner must verify the configured feature cohort and the
  // registered peers before returning these settings. Candidate files and
  // environment settings are not an approved source.
  readonly readApprovedSettings: () => Promise<ExplorerIdentitySettings | undefined>;
  readonly readLogoutRegistration: () => Promise<ExplorerRegistration | undefined>;
  readonly resolveTargetTransport: ResolveExplorerTargetTransport;
}

export async function buildExplorerIdentityListener(owners: ExplorerIdentityListenerOwners) {
  const { pool, tls, provider, verifyRelease, readApprovedSettings } = owners;
  const access = explorerCurrentAccess(verifyRelease);
  const observe = createExplorerTargetObserver(owners.resolveTargetTransport);
  const app = Fastify({
    logger: false,
    logController: new LogController({ disableRequestLogging: true }),
    trustProxy: false,
    bodyLimit: explorerRequestBytes,
    https: {
      ca: tls.ca,
      cert: tls.certificate,
      key: tls.privateKey,
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
    },
  });
  registerExplorerUiSettings(app, readApprovedSettings, provider.authorizationEndpoint);
  await registerExplorerLoginFlowRoutes(app, {
    pool,
    observe: observe,
    readApprovedRegistration: readApprovedSettings,
    confirmCurrentAccess: (registration, client, context, observation) =>
      access.confirm(client, registration, context, observation),
    provider: {
      ...provider,
      complete: (registration, claim, identity) =>
        completeExplorerProvider(pool, registration, claim, identity, verifyRelease, observe),
    },
    async resolveSelectedStep(registration, context) {
      const {
        participant_id,
        privacy_domain_id,
        principal_id,
        target_id,
        identity_subject_id,
        explorer_binding,
        credential_id,
        credential_revision,
      } = context;
      if (
        !participant_id ||
        !privacy_domain_id ||
        !principal_id ||
        !target_id ||
        !identity_subject_id ||
        !explorer_binding ||
        !credential_id ||
        !credential_revision
      ) {
        return undefined;
      }
      const selected = {
        participant_id,
        privacy_domain_id,
        principal_id,
        target_id,
        identity_subject_id,
        explorer_binding,
        credential_id,
        credential_revision,
      };
      const observation = await observe(registration, selected);
      return runScopedTransaction(
        pool,
        {
          participantId: participant_id,
          privacyDomainId: privacy_domain_id,
          actionIntentId: onboardingActions.createSession,
        },
        localOperationId,
        async (client) => {
          const state = await access.resume(client, registration, selected, observation);
          if (!state) return undefined;
          return {
            step: state.walletReady ? ExplorerLoginStep.Confirm : ExplorerLoginStep.Wallet,
            participant: { id: participant_id, display_name: state.displayName },
          };
        },
      );
    },
  });
  await registerExplorerSessionRoutes(app, {
    pool,
    readLogoutRegistration: owners.readLogoutRegistration,
    async readCurrentOwners() {
      const settings = await readApprovedSettings();
      if (!settings) return undefined;
      return {
        pool,
        registration: settings.registration,
        sign: settings.sign,
        observe: observe,
        readCurrentViewer: access.readCurrentViewer,
      };
    },
  });
  await registerExplorerWalletRoutes(app, async () => {
    const settings = await readApprovedSettings();
    if (!settings) return undefined;
    return {
      pool,
      registration: settings.registration,
      browserOrigin: settings.browserOrigin,
      observe: observe,
      ...settings.walletCustody,
      readActiveSetup: (client, context, observation) =>
        access.walletSetup(client, settings.registration, context, observation),
    };
  });
  await registerExplorerInviteRoutes(app, {
    pool,
    verifyRelease,
    provider,
    readServingTarget: observe,
    readApprovedSettings,
  });
  return app;
}
