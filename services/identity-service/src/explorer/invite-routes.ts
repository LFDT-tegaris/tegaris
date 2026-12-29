import type { FastifyInstance, RawServerBase } from 'fastify';
import {
  explorerAdmissionPeer,
  explorerNoStore,
  explorerRequestBytes,
  registerExplorerJsonParser,
} from './private-http.js';
import {
  explorerInviteActions,
  type InviteServiceOwners,
  type InviteSettings,
} from './invite-service.js';
import { ExplorerWalletFailure } from './wallet-setup.js';

const invitePrefix = '/internal/v1/explorer-login/wallet/invitations';

export async function registerExplorerInviteRoutes<RawServer extends RawServerBase>(
  app: FastifyInstance<RawServer>,
  owners: InviteServiceOwners & {
    readApprovedSettings: () => Promise<InviteSettings | undefined>;
  },
) {
  const actions = explorerInviteActions(owners);
  await app.register(async (router) => {
    registerExplorerJsonParser(router);
    for (const [action, handle] of Object.entries(actions)) {
      router.post(
        `${invitePrefix}::${action}`,
        { bodyLimit: explorerRequestBytes },
        async (request, reply) => {
          explorerNoStore(reply);
          try {
            const peer = explorerAdmissionPeer(request.raw.socket);
            if (!peer) return reply.code(403).send({ error: ExplorerWalletFailure.Denied.error });
            const settings = await owners.readApprovedSettings();
            if (!settings)
              return reply.code(503).send({ error: ExplorerWalletFailure.Unavailable.error });
            if (peer !== settings.registration.ui_peer) {
              return reply.code(403).send({ error: ExplorerWalletFailure.Denied.error });
            }
            const result = await handle(settings, request.body);
            return reply
              .code(result.status)
              .send('error' in result ? { error: result.error } : result.body);
          } catch {
            return reply.code(503).send({ error: ExplorerWalletFailure.Unavailable.error });
          }
        },
      );
    }
  });
}
