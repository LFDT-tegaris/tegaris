import { readExplorerInstallationStatus } from './installation-admin-status.js';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { IdentityKernelError, type IdentityKernel } from '../domain/identity-kernel.js';
import {
  ExplorerWalletReadScope,
  type IdentityRouteHeaders,
  type IdentityRouteHelpers,
} from '../identity-route-helpers.js';
import {
  issueAdminExplorerWalletInvitation,
  readExplorerAdminInstallation,
  type ExplorerWalletAdminSettings,
} from './wallet-admin-service.js';
import {
  readExplorerWalletRequests,
  dismissExplorerWalletRequest,
  WalletRequestDismissal,
} from './wallet-admin-store.js';
import { cancelExplorerWalletInvitation } from './wallet-invitation-store.js';

const uuid = z.uuidv7();
const requestQuery = z.strictObject({
  privacyDomainId: z.uuid(),
  limit: z.coerce.number().int().min(1).max(20).default(20),
  before: uuid.optional(),
});
const csrfIntent = onboardingActions.updateParticipant;
const mutations = {
  Dismiss: 'dismiss',
  Cancel: 'cancel',
  Issue: 'issue',
} as const;

export interface ExplorerWalletAdminRoutes {
  readonly readSettings: () => Promise<ExplorerWalletAdminSettings | undefined>;
  readonly sameOrigin: (
    headers: IdentityRouteHeaders,
  ) => { origin: string; host: string } | undefined;
}

function privacyDomain(headers: IdentityRouteHeaders) {
  const urn = z
    .string()
    .regex(/^urn:openpc:privacy-domain:[a-f0-9-]+$/u)
    .parse(headers['openpc-privacy-domain-id']);
  return z.uuid().parse(urn.slice('urn:openpc:privacy-domain:'.length));
}

export function registerExplorerWalletAdminRoutes(
  app: FastifyInstance,
  kernel: IdentityKernel,
  helpers: IdentityRouteHelpers,
  owners: ExplorerWalletAdminRoutes,
) {
  app.get('/v1/identity/explorer-wallet-requests', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const settings = await owners.readSettings();
      if (!settings || !helpers.authorizeCollectionRead) return reply.code(503).send();
      const input = requestQuery.parse(request.query);
      const actor = await helpers.authenticate(request.headers.cookie);
      const authority = await helpers.authorizeCollectionRead(
        actor,
        input.privacyDomainId,
        ExplorerWalletReadScope.Manage,
      );
      const page = await kernel.explorerWalletWorkbench(actor, authority, async (client) => {
        const scope = await readExplorerAdminInstallation(
          client,
          settings,
          actor.participantId,
          authority.privacyDomainId,
        );
        return (
          scope &&
          readExplorerWalletRequests(client, scope, { limit: input.limit, beforeId: input.before })
        );
      });
      if (!page) return reply.code(503).send();
      return reply.send({ items: page.items, next_request_id: page.nextRequestId ?? null });
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });

  app.get('/v1/identity/explorer-installation-status', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      if (!helpers.authorizeCollectionRead) return reply.code(503).send();
      const { privacyDomainId } = z
        .strictObject({ privacyDomainId: z.uuid() })
        .parse(request.query);
      const actor = await helpers.authenticate(request.headers.cookie);
      const authority = await helpers.authorizeCollectionRead(
        actor,
        privacyDomainId,
        ExplorerWalletReadScope.Manage,
      );
      return reply.send(
        await readExplorerInstallationStatus(kernel, actor, authority, await owners.readSettings()),
      );
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });

  const commands = [
    [mutations.Issue, '/v1/identity/explorer-wallet-invitations'],
    [mutations.Cancel, '/v1/identity/explorer-wallet-invitations/:id/cancel'],
    [mutations.Dismiss, '/v1/identity/explorer-wallet-requests/:id/dismiss'],
  ] as const;
  for (const [command, path] of commands) {
    app.post(path, async (request, reply) => {
      reply.header('Cache-Control', 'no-store').header('Referrer-Policy', 'no-referrer');
      try {
        const actor = await helpers.authenticate(request.headers.cookie);
        const privacy = privacyDomain(request.headers);
        const origin = owners.sameOrigin(request.headers);
        const csrf = request.headers['x-csrf-token'];
        if (!origin || typeof csrf !== 'string') throw new IdentityKernelError('PC-AUTH-0001');
        await kernel.verifyCsrf(actor.sessionToken, csrfIntent, origin.origin, origin.host, csrf);
        const issue = command === mutations.Issue;
        const parsed = issue
          ? z.strictObject({ binding_id: uuid }).parse(request.body).binding_id
          : z.strictObject({ id: uuid }).parse(request.params).id;
        if (!issue) z.strictObject({}).parse(request.body);
        const authority = await helpers.authorizeRead(
          actor,
          privacy,
          parsed,
          issue ? ExplorerWalletReadScope.Issue : ExplorerWalletReadScope.Cancel,
        );
        if (command === mutations.Cancel) {
          await kernel.explorerWalletWorkbench(
            actor,
            authority,
            (client) =>
              cancelExplorerWalletInvitation(
                client,
                { participantId: actor.participantId, privacyDomainId: privacy },
                parsed,
              ),
            true,
          );
          return reply.code(204).send();
        }
        const settings = await owners.readSettings();
        if (!settings) return reply.code(503).send();
        if (command === mutations.Dismiss) {
          const outcome = await kernel.explorerWalletWorkbench(
            actor,
            authority,
            async (client) => {
              const scope = await readExplorerAdminInstallation(
                client,
                settings,
                actor.participantId,
                privacy,
              );
              return scope && dismissExplorerWalletRequest(client, scope, parsed);
            },
            true,
          );
          if (outcome === WalletRequestDismissal.AlreadyCompleted) return reply.code(409).send();
          if (outcome === WalletRequestDismissal.NotFound) return reply.code(404).send();
          return reply.code(outcome ? 204 : 503).send();
        }
        const result = await issueAdminExplorerWalletInvitation(
          kernel,
          actor,
          authority,
          settings,
          parsed,
        );
        return reply.code(result.status).send('link' in result ? result.link : undefined);
      } catch (error) {
        return helpers.problem(reply, error);
      }
    });
  }
}
