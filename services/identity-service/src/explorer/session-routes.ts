import type { FastifyInstance, RawServerBase } from 'fastify';
import type { Pool } from 'pg';
import type { ExplorerRegistration } from './registration.js';
import {
  type ExplorerReply,
  explorerAdmissionPeer,
  explorerNoStore,
  explorerRequestBytes,
  registerExplorerJsonParser,
} from './private-http.js';
import {
  exchangeExplorerSession,
  refreshExplorerSession,
  logoutExplorerSession,
  type ExplorerSessionOwners,
} from './session-service.js';
import { ExplorerSessionError } from './session-contract.js';

const sessionPrefix = '/v1/explorer-login';
const operations = {
  exchange: exchangeExplorerSession,
  refresh: refreshExplorerSession,
} as const;

interface ExplorerSessionRoutes {
  pool: Pool;
  readCurrentOwners: () => Promise<ExplorerSessionOwners | undefined>;
  /** Logout is allowed for the registered session owner even if the module
   * becomes unavailable. The approved registration owner still supplies it.
   */
  readLogoutRegistration: () => Promise<ExplorerRegistration | undefined>;
}

const sendFailure = <RawServer extends RawServerBase>(
  reply: ExplorerReply<RawServer>,
  failure: (typeof ExplorerSessionError)[keyof typeof ExplorerSessionError],
) => reply.code(failure.status).send({ error: { code: failure.code } });

export async function registerExplorerSessionRoutes<RawServer extends RawServerBase>(
  app: FastifyInstance<RawServer>,
  dependencies: ExplorerSessionRoutes,
) {
  await app.register(async (router) => {
    registerExplorerJsonParser(router);
    for (const [verb, operation] of Object.entries(operations)) {
      router.post(
        `${sessionPrefix}/${verb}`,
        { bodyLimit: explorerRequestBytes },
        async (request, reply) => {
          explorerNoStore(reply);
          try {
            const peer = explorerAdmissionPeer(request.raw.socket);
            if (!peer) return sendFailure(reply, ExplorerSessionError.ClientDenied);
            const owners = await dependencies.readCurrentOwners();
            if (!owners) return sendFailure(reply, ExplorerSessionError.Unavailable);
            if (peer !== owners.registration.session_peer)
              return sendFailure(reply, ExplorerSessionError.ClientDenied);
            const result = await operation(owners, request.body);
            return 'body' in result
              ? reply.code(result.status).send(result.body)
              : sendFailure(reply, result);
          } catch {
            return sendFailure(reply, ExplorerSessionError.Unavailable);
          }
        },
      );
    }
    router.post(
      `${sessionPrefix}/logout`,
      { bodyLimit: explorerRequestBytes },
      async (request, reply) => {
        explorerNoStore(reply);
        try {
          const peer = explorerAdmissionPeer(request.raw.socket);
          if (!peer) return sendFailure(reply, ExplorerSessionError.ClientDenied);
          const registration = await dependencies.readLogoutRegistration();
          if (!registration) return sendFailure(reply, ExplorerSessionError.Unavailable);
          if (peer !== registration.session_peer)
            return sendFailure(reply, ExplorerSessionError.ClientDenied);
          const result = await logoutExplorerSession(dependencies.pool, registration, request.body);
          return 'code' in result ? sendFailure(reply, result) : reply.code(result.status).send();
        } catch {
          return sendFailure(reply, ExplorerSessionError.Unavailable);
        }
      },
    );
  });
}
