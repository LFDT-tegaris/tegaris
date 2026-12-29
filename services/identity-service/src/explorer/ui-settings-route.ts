import type { FastifyInstance, RawServerBase } from 'fastify';
import { explorerUiSettingsPath } from '../../../../packages/security-kernel/src/explorer-login-steps.js';
import { explorerAdmissionPeer, explorerNoStore } from './private-http.js';
import type { ExplorerRegistration } from './registration.js';

export function registerExplorerUiSettings<Server extends RawServerBase>(
  app: FastifyInstance<Server>,
  current: () => Promise<{ registration: ExplorerRegistration; browserOrigin: string } | undefined>,
  providerAuthorizationUrl: string,
) {
  app.get(explorerUiSettingsPath, async (request, reply) => {
    explorerNoStore(reply);
    const peer = explorerAdmissionPeer(request.raw.socket);
    if (!peer || request.url.includes('?')) return reply.code(403).send();
    const approved = await current();
    if (!approved) return reply.code(503).send();
    if (peer !== approved.registration.ui_peer) return reply.code(403).send();
    return reply.send({
      browser_origin: approved.browserOrigin,
      callback_url: approved.registration.redirect_uri,
      provider_authorization_url: providerAuthorizationUrl,
    });
  });
}
