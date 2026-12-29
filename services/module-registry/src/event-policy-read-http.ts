import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { participantAdministrativeReadActions } from '../../../packages/security-kernel/src/administrative-operations.js';
import { contractReadActions } from '../../../packages/security-kernel/src/contract-read-actions.js';
import { canonicalJson } from './domain/canonical-json.js';
import { ContractError, policyErrors } from './domain/errors.js';
import { readEventPolicyVersion } from './db/event-policy-read.js';
import { readEventPolicyLifecycle } from './db/event-policy-lifecycle-read.js';
import {
  eventPolicyReadQuerySchema,
  eventLifecycleRepresentation,
} from './event-policy-read-contract.js';
import {
  headers,
  scope,
  problem,
  type PublicApprovalRouteOptions,
} from './public-approval-http.js';

const reference = z
  .string()
  .regex(
    /^urn:openpc:policy-version:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
export function registerEventPolicyReadRoutes(
  app: FastifyInstance,
  options: PublicApprovalRouteOptions,
) {
  app.get('/api/v1/policy-versions/:id/event-authoring', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const params = z.strictObject({ id: reference }).safeParse(request.params);
      const query = eventPolicyReadQuerySchema.safeParse(request.query);
      if (!params.success || !query.success) throw new ContractError(policyErrors.invalidInput);
      const h = headers(request, false);
      const id = params.data.id.slice(-36);
      const input = {
        actionIntentId: participantAdministrativeReadActions.policyVersion,
        resourceId: id,
        stepUpRequired: false,
      };
      const authorized = await options.authorize(request.headers, input);
      const read =
        query.data.representation === eventLifecycleRepresentation
          ? readEventPolicyLifecycle
          : readEventPolicyVersion;
      const result = await read(
        options.pool,
        scope(authorized.actor, authorized.privacyDomainId, h, input.actionIntentId, id),
        id,
      );
      // A version read is not a grant to disclose a separately governed ABI.
      const bindingRead = await options.authorize(request.headers, {
        actionIntentId: contractReadActions.binding,
        resourceId: result.runtimeBindingId.slice(-36),
        stepUpRequired: false,
      });
      const current = await options.authorize(request.headers, input);
      if (
        canonicalJson(current) !== canonicalJson(authorized) ||
        bindingRead.privacyDomainId !== authorized.privacyDomainId ||
        bindingRead.actor.participantId !== authorized.actor.participantId ||
        bindingRead.actor.principalId !== authorized.actor.principalId ||
        bindingRead.sessionToken !== authorized.sessionToken
      )
        throw new ContractError(policyErrors.unavailableAuthority);
      return reply.send(result);
    } catch (error) {
      return problem(reply, error, String(request.headers['x-request-id'] ?? ''));
    }
  });
}
