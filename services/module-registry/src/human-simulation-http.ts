import { onboardingActions } from '../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { FastifyInstance } from 'fastify';
import { participantAdministrativeReadActions } from '../../../packages/security-kernel/src/administrative-operations.js';
import { runtimeInvocationCapabilityIds } from '../../../packages/security-kernel/src/runtime-invocation-capabilities.js';
import { scopedRead } from './db/rpc-access-read-store.js';
import { readHumanSimulationChoices } from './db/human-simulation-catalogue.js';
import { pcCbor1, canonicalJson } from './domain/digest.js';
import { ContractError, policyErrors } from './domain/errors.js';
import { humanSimulationQuery } from './human-simulation-contract.js';
import {
  readHumanSimulationCursor,
  nextHumanSimulationCursor,
} from './human-simulation-pagination.js';
import {
  headers,
  scope,
  problem,
  type PublicApprovalRouteOptions,
} from './public-approval-http.js';

export function registerHumanSimulationRoutes(
  app: FastifyInstance,
  options: PublicApprovalRouteOptions,
) {
  app.get('/api/v1/policy-human-simulation-authorities', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const query = humanSimulationQuery.safeParse(request.query);
      if (!query.success) throw new ContractError(policyErrors.invalidInput);
      const h = headers(request, false);
      const actionIntentId =
        query.data.method === 'eth_getLogs'
          ? onboardingActions.readParticipants
          : participantAdministrativeReadActions.modules;
      const input = { actionIntentId, resourceId: h.participantId, stepUpRequired: false };
      const authorized = await options.authorize(request.headers, input);
      const readScope = scope(
        authorized.actor,
        authorized.privacyDomainId,
        h,
        actionIntentId,
        h.participantId,
      );
      const { cursor, ...filter } = query.data;
      const binding = pcCbor1({
        filter,
        actor: authorized.actor,
        privacyDomainId: authorized.privacyDomainId,
      }).digest.toString('hex');
      const after = readHumanSimulationCursor(cursor, authorized.sessionToken, binding);
      const rows = await scopedRead(options.pool, readScope, (client) =>
        readHumanSimulationChoices(client, {
          participantId: readScope.participantId,
          privacyDomainId: readScope.privacyDomainId,
          ...filter,
          ...(filter.method === 'eth_getLogs'
            ? {
                readAuthority: {
                  principalId: readScope.principalId,
                  sessionId: readScope.authority.sessionId,
                },
              }
            : {}),
          capability:
            filter.method === 'eth_getLogs'
              ? null
              : filter.method === 'eth_sendRawTransaction'
                ? runtimeInvocationCapabilityIds.signedTransactionSubmission
                : runtimeInvocationCapabilityIds.callResultDisclosure,
          ...(after === undefined ? {} : { after }),
        }),
      );
      const fresh = await options.authorize(request.headers, input);
      if (
        fresh.sessionToken !== authorized.sessionToken ||
        fresh.privacyDomainId !== authorized.privacyDomainId ||
        canonicalJson(fresh.actor) !== canonicalJson(authorized.actor)
      )
        throw new ContractError(policyErrors.unavailableAuthority);
      const items = rows.slice(0, filter.limit);
      return reply.send({
        items,
        authorizedEmpty: items.length === 0,
        nextCursor: nextHumanSimulationCursor(
          rows.length > filter.limit ? items.at(-1) : undefined,
          authorized.sessionToken,
          binding,
        ),
      });
    } catch (error) {
      return problem(reply, error, String(request.headers['x-request-id'] ?? ''));
    }
  });
}
