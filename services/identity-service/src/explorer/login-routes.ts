import { ExplorerLoginStep } from '../../../../packages/security-kernel/src/explorer-login-steps.js';
import type { FastifyInstance, RawServerBase } from 'fastify';
import type { Pool } from 'pg';
import type { OidcClientConfiguration } from '../domain/oidc-authorization.js';
import type { OidcIdentityProofAdapter, VerifiedOidcIdentity } from '../domain/trust-adapter.js';
import {
  beginExplorerProviderSignIn,
  claimExplorerProviderReturn,
  explorerProviderFailure,
  type ClaimedProviderCode,
  verifyExplorerProviderReturn,
} from './provider-flow.js';
import { ExplorerCallbackError, ExplorerFlowProtocol } from './login-contract.js';
import { confirmExplorerLogin, ExplorerConfirmation } from './confirm-login.js';
import type { explorerFlowStateCustody } from './flow-custody.js';
import {
  cancelExplorerLoginFlow,
  ExplorerFlowResumeStatus,
  resumeExplorerLoginFlow,
  startExplorerLoginFlow,
} from './flow-service.js';
import {
  type ExplorerReply,
  explorerAdmissionPeer,
  explorerNoStore,
  explorerRequestBytes,
  registerExplorerJsonParser,
} from './private-http.js';
import type { ExplorerRegistration } from './registration.js';
import type { ObserveExplorerTarget } from './target-observation.js';

const explorerLoginPrefix = '/internal/v1/explorer-login';

const LoginFailure = {
  Invalid: { status: 400, code: 'invalid_request' },
  Denied: { status: 403, code: 'access_denied' },
  Unavailable: { status: 503, code: 'temporarily_unavailable' },
} as const;

type FlowContext = Extract<
  Awaited<ReturnType<typeof resumeExplorerLoginFlow>>,
  { status: typeof ExplorerFlowResumeStatus.Resumed }
>['context'];
type SelectedStep = {
  step: typeof ExplorerLoginStep.Wallet | typeof ExplorerLoginStep.Confirm;
  participant: { id: string; display_name: string };
};

interface ApprovedExplorerRegistration {
  registration: ExplorerRegistration;
  stateCustody: ReturnType<typeof explorerFlowStateCustody>;
}

interface ExplorerOidcContinuation {
  readonly configuration: OidcClientConfiguration;
  readonly authorizationEndpoint: string;
  readonly adapter: OidcIdentityProofAdapter;
  complete(
    registration: ExplorerRegistration,
    claim: ClaimedProviderCode,
    identity: VerifiedOidcIdentity,
  ): Promise<boolean>;
}

interface ExplorerLoginDependencies {
  readonly pool: Pool;
  readonly observe: ObserveExplorerTarget;
  readonly confirmCurrentAccess?: (
    registration: ExplorerRegistration,
    ...arguments_: Parameters<Parameters<typeof confirmExplorerLogin>[4]>
  ) => ReturnType<Parameters<typeof confirmExplorerLogin>[4]>;
  readonly provider?: ExplorerOidcContinuation;
  readonly readApprovedRegistration: () => Promise<ApprovedExplorerRegistration | undefined>;
  readonly resolveSelectedStep: (
    registration: ExplorerRegistration,
    context: FlowContext,
  ) => Promise<SelectedStep | undefined>;
}

const sendFailure = <RawServer extends RawServerBase>(
  reply: ExplorerReply<RawServer>,
  failure: (typeof LoginFailure)[keyof typeof LoginFailure],
) => reply.code(failure.status).send({ error: { code: failure.code } });

/** Install on the private mutual-TLS listener only. The approved configuration
 * owner must supply registration and state custody for these operations.
 */
export async function registerExplorerLoginFlowRoutes<RawServer extends RawServerBase>(
  app: FastifyInstance<RawServer>,
  dependencies: ExplorerLoginDependencies,
) {
  await app.register<RawServer>(async (flowRoutes) => {
    registerExplorerJsonParser(flowRoutes);
    const operations = {
      'start': async (
        body: unknown,
        approved: ApprovedExplorerRegistration,
        reply: ExplorerReply<RawServer>,
      ) => {
        const client = await dependencies.pool.connect();
        try {
          const started = await startExplorerLoginFlow(
            client,
            approved.registration,
            approved.stateCustody,
            body,
          );
          return started ? reply.code(201).send(started) : sendFailure(reply, LoginFailure.Invalid);
        } finally {
          client.release();
        }
      },
      'confirm': async (
        body: unknown,
        approved: ApprovedExplorerRegistration,
        reply: ExplorerReply<RawServer>,
      ) => {
        const currentAccess = dependencies.confirmCurrentAccess;
        const confirmation = currentAccess
          ? await confirmExplorerLogin(
              dependencies.pool,
              approved.registration,
              approved.stateCustody,
              body,
              (client, context, observation) =>
                currentAccess(approved.registration, client, context, observation),
              dependencies.observe,
            )
          : undefined;
        if (confirmation?.status === ExplorerConfirmation.Invalid)
          return sendFailure(reply, LoginFailure.Invalid);
        if (confirmation?.status === ExplorerConfirmation.Unavailable)
          return sendFailure(reply, LoginFailure.Unavailable);
        if (confirmation?.status === ExplorerConfirmation.WalletRequired)
          return reply.send({ step: ExplorerLoginStep.Wallet });
        if (
          confirmation?.status === ExplorerConfirmation.Authorized &&
          'location' in confirmation
        ) {
          return reply.send({ step: ExplorerLoginStep.Redirect, location: confirmation.location });
        }
        const provider = dependencies.provider;
        if (!provider) return sendFailure(reply, LoginFailure.Unavailable);
        const endpoint = new URL(provider.authorizationEndpoint);
        if (
          endpoint.protocol !== 'https:' ||
          endpoint.username ||
          endpoint.password ||
          provider.authorizationEndpoint.includes('?') ||
          provider.authorizationEndpoint.includes('#')
        ) {
          return sendFailure(reply, LoginFailure.Unavailable);
        }
        const client = await dependencies.pool.connect();
        try {
          const authorization = await beginExplorerProviderSignIn(
            client,
            approved.registration,
            provider.configuration,
            approved.stateCustody,
            body,
          );
          if (!authorization) return sendFailure(reply, LoginFailure.Denied);
          endpoint.search = new URLSearchParams({
            response_type: ExplorerFlowProtocol.responseType,
            scope: 'openid',
            client_id: provider.configuration.clientId,
            redirect_uri: provider.configuration.redirectUri,
            state: authorization.state,
            nonce: authorization.nonce,
            code_challenge: authorization.challenge,
            code_challenge_method: authorization.challengeMethod,
          }).toString();
          return reply.send({
            step: ExplorerLoginStep.SignIn,
            authorization: { state: authorization.state, location: endpoint.href },
          });
        } finally {
          client.release();
        }
      },
      'provider-return': async (
        body: unknown,
        approved: ApprovedExplorerRegistration,
        reply: ExplorerReply<RawServer>,
      ) => {
        const provider = dependencies.provider;
        if (!provider) return sendFailure(reply, LoginFailure.Unavailable);
        const client = await dependencies.pool.connect();
        let claim;
        try {
          claim = await claimExplorerProviderReturn(
            client,
            approved.registration,
            provider.configuration,
            approved.stateCustody,
            body,
          );
        } finally {
          client.release();
        }
        if (!claim) return sendFailure(reply, LoginFailure.Denied);
        let failure: (typeof ExplorerCallbackError)[keyof typeof ExplorerCallbackError];
        if ('failure' in claim) {
          failure = claim.failure;
        } else {
          try {
            const identity = await verifyExplorerProviderReturn(provider.adapter, claim);
            if (identity && (await provider.complete(approved.registration, claim, identity))) {
              return reply.code(204).send();
            }
            failure = ExplorerCallbackError.Denied;
          } catch {
            failure = ExplorerCallbackError.Unavailable;
          }
        }
        const teardown = await dependencies.pool.connect();
        try {
          const location = await explorerProviderFailure(
            teardown,
            approved.registration,
            claim,
            failure,
          );
          return location
            ? reply.send({ step: ExplorerLoginStep.Redirect, location })
            : sendFailure(reply, LoginFailure.Denied);
        } finally {
          teardown.release();
        }
      },
      'cancel': async (
        body: unknown,
        approved: ApprovedExplorerRegistration,
        reply: ExplorerReply<RawServer>,
      ) => {
        const client = await dependencies.pool.connect();
        try {
          const location = await cancelExplorerLoginFlow(
            client,
            approved.registration,
            approved.stateCustody,
            body,
          );
          return location
            ? reply.send({ step: ExplorerLoginStep.Redirect, location })
            : sendFailure(reply, LoginFailure.Denied);
        } finally {
          client.release();
        }
      },
      'resume': async (
        body: unknown,
        approved: ApprovedExplorerRegistration,
        reply: ExplorerReply<RawServer>,
      ) => {
        const client = await dependencies.pool.connect();
        let resumed;
        try {
          resumed = await resumeExplorerLoginFlow(client, approved.registration, body);
        } finally {
          client.release();
        }
        if (resumed.status === ExplorerFlowResumeStatus.Invalid)
          return sendFailure(reply, LoginFailure.Invalid);
        if (resumed.status === ExplorerFlowResumeStatus.Denied)
          return sendFailure(reply, LoginFailure.Denied);
        const { csrf_token, context } = resumed;
        if (!context.login_ref) return reply.send({ step: ExplorerLoginStep.SignIn, csrf_token });
        const selected = await dependencies.resolveSelectedStep(approved.registration, context);
        return selected
          ? reply.send({
              ...selected,
              csrf_token,
              ...(selected.step === ExplorerLoginStep.Wallet && {
                expires_at: Math.floor(context.expires_at.getTime() / 1000),
              }),
            })
          : sendFailure(reply, LoginFailure.Unavailable);
      },
    };
    for (const [operation, run] of Object.entries(operations)) {
      flowRoutes.post(
        `${explorerLoginPrefix}/flows::${operation}`,
        {
          bodyLimit: explorerRequestBytes,
        },
        async (request, reply) => {
          explorerNoStore(reply);
          try {
            const peer = explorerAdmissionPeer(request.raw.socket);
            if (!peer) return sendFailure(reply, LoginFailure.Denied);
            const approved = await dependencies.readApprovedRegistration();
            if (!approved) return sendFailure(reply, LoginFailure.Unavailable);
            if (peer !== approved.registration.ui_peer)
              return sendFailure(reply, LoginFailure.Denied);
            return await run(request.body, approved, reply);
          } catch {
            return sendFailure(reply, LoginFailure.Unavailable);
          }
        },
      );
    }
  });
}
