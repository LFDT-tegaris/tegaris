import { ExplorerLoginStep } from '../../../../packages/security-kernel/src/explorer-login-steps.js';
import { timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import type { OidcClientConfiguration } from '../domain/oidc-authorization.js';
import type { OidcIdentityProofAdapter } from '../domain/trust-adapter.js';
import { verifyExplorerWalletSignature } from '../domain/wallet-rpc-crypto.js';
import { explorerFlowDigest, explorerFlowToken } from './flow-custody.js';
import {
  completeWalletInviteProvider,
  useSelectedWalletInvite,
  type WalletInviteAccessOwners,
} from './invite-access.js';
import { WalletInviteStage, type explorerInviteCustody } from './invite-custody.js';
import { ExplorerFlowProtocol, explorerOpaqueToken } from './login-contract.js';
import { verifyExplorerProviderCode } from './provider-flow.js';
import type { ExplorerRegistration } from './registration.js';
import {
  consumeExplorerWalletChallenge,
  issueExplorerWalletChallenge,
  readExplorerWalletChallenge,
} from './wallet-challenge-store.js';
import type { explorerWalletMessageCustody } from './wallet-message-custody.js';
import { ExplorerWalletFailure, ExplorerWalletStatus } from './wallet-setup.js';

const maxTicketCharacters = 3_072;
const inviteProviderScope = 'openid';
const millisecondsPerSecond = 1_000;
const startBody = z.strictObject({ token: explorerOpaqueToken });
const ticketBody = z.strictObject({ ticket: z.string().min(1).max(maxTicketCharacters) });
const returnBody = ticketBody.extend({
  state: explorerOpaqueToken,
  code: z.string().min(1).max(2_048),
});
const challengeBody = ticketBody.extend({ csrf_token: explorerOpaqueToken });
const verifyBody = challengeBody.extend({
  challenge_id: z.uuidv7(),
  signature: z.string().regex(/^0x[0-9a-f]{130}$/u),
});

export interface InviteSettings {
  readonly registration: ExplorerRegistration;
  readonly inviteCustody: ReturnType<typeof explorerInviteCustody>;
  readonly walletCustody: ReturnType<typeof explorerWalletMessageCustody>;
  readonly browserOrigin: string;
}

export interface InviteServiceOwners extends WalletInviteAccessOwners {
  readonly provider: {
    readonly configuration: OidcClientConfiguration;
    readonly authorizationEndpoint: string;
    readonly adapter: OidcIdentityProofAdapter;
  };
}

const digestMatches = (left: string, right: string) =>
  timingSafeEqual(explorerFlowDigest(left), explorerFlowDigest(right));

function providerSettingsMatch(
  registration: ExplorerRegistration,
  configuration: OidcClientConfiguration,
) {
  return (
    registration.oidc_issuer === configuration.issuer &&
    registration.oidc_client_id === configuration.clientId
  );
}

export function explorerInviteActions(owners: InviteServiceOwners) {
  const { provider } = owners;
  return {
    async start(settings: InviteSettings, body: unknown) {
      const request = startBody.safeParse(body);
      if (!request.success) return ExplorerWalletFailure.Invalid;
      if (!providerSettingsMatch(settings.registration, provider.configuration)) {
        return ExplorerWalletFailure.Unavailable;
      }
      const target = new URL(provider.authorizationEndpoint);
      if (
        target.protocol !== 'https:' ||
        target.username ||
        target.password ||
        provider.authorizationEndpoint.includes('?') ||
        provider.authorizationEndpoint.includes('#')
      )
        return ExplorerWalletFailure.Unavailable;
      const state = explorerFlowToken();
      const verifier = explorerFlowToken();
      const nonce = explorerFlowToken();
      const expiresAt =
        Date.now() + ExplorerFlowProtocol.flowLifetimeSeconds * millisecondsPerSecond;
      const ticket = await settings.inviteCustody.seal(settings.registration.registration_id, {
        stage: WalletInviteStage.Provider,
        flowId: explorerFlowToken(),
        tokenDigest: explorerFlowDigest(request.data.token).toString('base64url'),
        expiresAt,
        state,
        verifier,
        nonce,
      });
      target.search = new URLSearchParams({
        response_type: ExplorerFlowProtocol.responseType,
        client_id: provider.configuration.clientId,
        redirect_uri: provider.configuration.redirectUri,
        scope: inviteProviderScope,
        state,
        nonce,
        code_challenge: explorerFlowDigest(verifier).toString('base64url'),
        code_challenge_method: ExplorerFlowProtocol.challengeMethod,
      }).toString();
      return {
        status: 200,
        body: { step: ExplorerLoginStep.SignIn, ticket, state, location: target.href },
      };
    },
    async return(settings: InviteSettings, body: unknown) {
      const request = returnBody.safeParse(body);
      if (!request.success) return ExplorerWalletFailure.Invalid;
      const ticket = await settings.inviteCustody.read(
        settings.registration.registration_id,
        request.data.ticket,
      );
      if (
        ticket?.stage !== WalletInviteStage.Provider ||
        !digestMatches(ticket.state, request.data.state) ||
        !providerSettingsMatch(settings.registration, provider.configuration)
      )
        return ExplorerWalletFailure.Denied;
      const identity = await verifyExplorerProviderCode(provider.adapter, {
        authorizationCode: request.data.code,
        codeVerifier: ticket.verifier,
        issuer: provider.configuration.issuer,
        clientId: provider.configuration.clientId,
        redirectUri: provider.configuration.redirectUri,
        expectedNonceDigest: `sha256:${explorerFlowDigest(ticket.nonce).toString('hex')}`,
      });
      if (!identity) return ExplorerWalletFailure.Denied;
      const selected = await completeWalletInviteProvider(
        owners,
        settings.registration,
        ticket,
        identity,
      );
      if (!selected) return ExplorerWalletFailure.Denied;
      return {
        status: 200,
        body: {
          ticket: await settings.inviteCustody.seal(
            settings.registration.registration_id,
            selected,
          ),
          expires_at: Math.floor(selected.expiresAt / millisecondsPerSecond),
        },
      };
    },
    async status(settings: InviteSettings, body: unknown) {
      const request = ticketBody.safeParse(body);
      if (!request.success) return ExplorerWalletFailure.Invalid;
      const ticket = await settings.inviteCustody.read(
        settings.registration.registration_id,
        request.data.ticket,
      );
      if (ticket?.stage !== WalletInviteStage.VerifyWallet) return ExplorerWalletFailure.Denied;
      const status = await useSelectedWalletInvite(
        owners,
        settings.registration,
        ticket,
        async (_client, current) => ({
          status: ExplorerWalletStatus.Verify,
          address: current.invitation.wallet_address,
          csrf_token: ticket.csrfToken,
        }),
      );
      return status ? { status: 200, body: status } : ExplorerWalletFailure.Denied;
    },
    async challenge(settings: InviteSettings, body: unknown) {
      const request = challengeBody.safeParse(body);
      if (!request.success) return ExplorerWalletFailure.Invalid;
      const ticket = await settings.inviteCustody.read(
        settings.registration.registration_id,
        request.data.ticket,
      );
      if (
        ticket?.stage !== WalletInviteStage.VerifyWallet ||
        !digestMatches(ticket.csrfToken, request.data.csrf_token)
      ) {
        return ExplorerWalletFailure.Denied;
      }
      const setup = {
        flowDigest: explorerFlowDigest(ticket.flowId),
        flowExpiresAt: new Date(ticket.expiresAt),
        invitationId: ticket.invitationId,
      };
      const challenge = await useSelectedWalletInvite(
        owners,
        settings.registration,
        ticket,
        (client, current) =>
          issueExplorerWalletChallenge(client, current.owner, setup, {
            bindingId: current.invitation.wallet_binding_id,
            approvedBrowserOrigin: settings.browserOrigin,
            sealMessage: settings.walletCustody.sealMessage,
          }),
      );
      return challenge ? { status: 200, body: challenge } : ExplorerWalletFailure.Denied;
    },
    async verify(settings: InviteSettings, body: unknown) {
      const request = verifyBody.safeParse(body);
      if (!request.success) return ExplorerWalletFailure.Invalid;
      const ticket = await settings.inviteCustody.read(
        settings.registration.registration_id,
        request.data.ticket,
      );
      if (
        ticket?.stage !== WalletInviteStage.VerifyWallet ||
        !digestMatches(ticket.csrfToken, request.data.csrf_token)
      ) {
        return ExplorerWalletFailure.Denied;
      }
      const setup = {
        flowDigest: explorerFlowDigest(ticket.flowId),
        flowExpiresAt: new Date(ticket.expiresAt),
        invitationId: ticket.invitationId,
      };
      const { challenge_id: challengeId, signature } = request.data;
      const challenge = await useSelectedWalletInvite(
        owners,
        settings.registration,
        ticket,
        (client, current) => readExplorerWalletChallenge(client, current.owner, setup, challengeId),
      );
      if (!challenge) return ExplorerWalletFailure.RestartVerification;
      const message = await settings.walletCustody.openMessage(
        challengeId,
        challenge.message_sealed,
      );
      if (!message) return ExplorerWalletFailure.Unavailable;
      if (
        !verifyExplorerWalletSignature({
          message,
          signature,
          walletAddress: challenge.wallet_address,
        })
      ) {
        return ExplorerWalletFailure.Denied;
      }
      const consumed = await useSelectedWalletInvite(
        owners,
        settings.registration,
        ticket,
        (client, current) =>
          consumeExplorerWalletChallenge(client, current.owner, setup, {
            challengeId,
            originalMessage: message,
            binding: {
              address: challenge.wallet_address,
              bindingId: challenge.wallet_binding_id,
              epoch: challenge.binding_epoch,
            },
          }),
      );
      return consumed
        ? { status: 202, body: { status: ExplorerWalletStatus.Pending } }
        : ExplorerWalletFailure.RestartVerification;
    },
  } as const;
}
