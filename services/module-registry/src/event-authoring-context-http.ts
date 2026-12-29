import type { FastifyInstance } from 'fastify';
import { participantAdministrativeReadActions } from '../../../packages/security-kernel/src/administrative-operations.js';
import { listRequest, nextCursor } from '../../control-api/src/configuration/pagination.js';
import { readEventAuthoringBases } from './db/event-authoring-context.js';
import {
  eventAuthoringBasePageSchema,
  eventAuthoringBaseQuerySchema,
} from './event-authoring-context-contract.js';
import { canonicalJson } from './domain/canonical-json.js';
import { ContractError, policyErrors } from './domain/errors.js';
import {
  headers,
  scope,
  problem,
  type PublicApprovalRouteOptions,
} from './public-approval-http.js';

export function registerEventAuthoringContextRoutes(
  app: FastifyInstance,
  options: PublicApprovalRouteOptions,
) {
  app.get('/api/v1/policy-versions/event-authoring-bases', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const query = eventAuthoringBaseQuerySchema.safeParse(request.query);
      if (!query.success) throw new ContractError(policyErrors.invalidInput);
      const h = headers(request, false);
      const input = {
        actionIntentId: participantAdministrativeReadActions.policyVersions,
        resourceId: h.participantId,
        stepUpRequired: false,
      };
      const authorized = await options.authorize(request.headers, input);
      const list = listRequest(
        query.data,
        authorized.sessionToken,
        authorized.actor.participantId,
        authorized.privacyDomainId,
        'event-authoring-base',
        new Set(),
      );
      const result = await readEventAuthoringBases(
        options.pool,
        scope(
          authorized.actor,
          authorized.privacyDomainId,
          h,
          input.actionIntentId,
          h.participantId,
        ),
        list,
      );
      const current = await options.authorize(request.headers, input);
      if (canonicalJson(current) !== canonicalJson(authorized))
        throw new ContractError(policyErrors.unavailableAuthority);
      const { next, ...page } = result;
      return reply.send(
        eventAuthoringBasePageSchema.parse({
          ...page,
          nextCursor: nextCursor(
            list,
            next,
            authorized.sessionToken,
            authorized.actor.participantId,
            authorized.privacyDomainId,
            'event-authoring-base',
          ),
          completeness: 'COMPLETE',
          authorizedEmpty: page.items.length === 0,
        }),
      );
    } catch (error) {
      return problem(reply, error, String(request.headers['x-request-id'] ?? ''));
    }
  });
}
