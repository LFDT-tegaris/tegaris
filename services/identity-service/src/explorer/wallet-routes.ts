import type { FastifyInstance, RawServerBase } from 'fastify';
import {
  explorerAdmissionPeer,
  explorerNoStore,
  explorerRequestBytes,
  registerExplorerJsonParser,
} from './private-http.js';
import {
  explorerWalletChallenge,
  explorerWalletRequest,
  explorerWalletStatus,
  explorerWalletVerify,
  ExplorerWalletFailure,
  type ExplorerWalletSetupOwner,
} from './wallet-setup.js';

const walletPrefix = '/internal/v1/explorer-login/wallet';

export async function registerExplorerWalletRoutes<RawServer extends RawServerBase>(
  app: FastifyInstance<RawServer>,
  readApprovedOwner: () => Promise<ExplorerWalletSetupOwner | undefined>,
) {
  await app.register(async (router) => {
    registerExplorerJsonParser(router);
    const operations = {
      status: explorerWalletStatus,
      request: explorerWalletRequest,
      challenge: explorerWalletChallenge,
      verify: explorerWalletVerify,
    } as const;
    for (const [verb, run] of Object.entries(operations)) {
      router.post(
        `${walletPrefix}/${verb}`,
        { bodyLimit: explorerRequestBytes },
        async (request, reply) => {
          explorerNoStore(reply);
          try {
            const peer = explorerAdmissionPeer(request.raw.socket);
            if (!peer) return reply.code(403).send({ error: ExplorerWalletFailure.Denied.error });
            const owner = await readApprovedOwner();
            if (!owner)
              return reply.code(503).send({ error: ExplorerWalletFailure.Unavailable.error });
            if (peer !== owner.registration.ui_peer) {
              return reply.code(403).send({ error: ExplorerWalletFailure.Denied.error });
            }
            const result = await run(owner, request.body);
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
