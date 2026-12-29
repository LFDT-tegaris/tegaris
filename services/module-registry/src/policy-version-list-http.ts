import type { FastifyInstance } from 'fastify';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { listRequest, nextCursor } from '../../control-api/src/configuration/pagination.js';
import { configurationProblem } from '../../control-api/src/configuration/problem.js';
import { ConfigurationRepositoryError } from '../../control-api/src/configuration/persistence/types.js';
import {
  policyVersionReadPageSchema,
  policyVersionSummaryPageSchema,
} from './policy-version-read-contract.js';
import { readPolicyVersions } from './db/policy-version-read-store.js';
import {
  headers,
  scope,
  problem,
  responseHeaders,
  type PublicApprovalRouteOptions,
} from './public-approval-http.js';
import { canonicalJson } from './domain/canonical-json.js';
import { ContractError } from './domain/errors.js';

const querySchema = z.strictObject({
  cursor: z.string().min(1).max(2048).optional(),
  filter: z.string().min(1).max(324).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  sort: z.enum(['updatedAt', '-updatedAt']).optional(),
  view: z.enum(['full', 'summary']).default('full'),
});

export function registerPolicyVersionList(
  app: FastifyInstance,
  options: PublicApprovalRouteOptions,
) {
  app.get('/api/v1/policy-versions', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    let stage: 'QUERY' | 'READ' | 'RESPONSE' = 'QUERY';
    try {
      const h = headers(request, false);
      const query = querySchema.parse(request.query);
      const input = {
        actionIntentId: 'ACT-POLICY_VERSIONS_READ_COLLECTION-V1',
        resourceId: h.participantId,
        stepUpRequired: false,
      };
      const authorized = await options.authorize(request.headers, input);
      const list = listRequest(
        query,
        authorized.sessionToken,
        authorized.actor.participantId,
        authorized.privacyDomainId,
        'policy-version',
        new Set(['policySetId']),
      );
      if (
        list.filter &&
        (list.filter.operator !== 'eq' ||
          !/^urn:openpc:policy-set:[0-9a-f-]{36}$/u.test(list.filter.value))
      )
        throw new ConfigurationRepositoryError('PC-DATA-6004');
      stage = 'READ';
      const result = await readPolicyVersions(
        options.pool,
        scope(
          authorized.actor,
          authorized.privacyDomainId,
          h,
          input.actionIntentId,
          h.participantId,
        ),
        list,
        query.view === 'summary',
      );
      const fresh = await options.authorize(request.headers, input);
      if (canonicalJson(fresh) !== canonicalJson(authorized))
        throw new ContractError('PC-POLICY-2004');
      stage = 'RESPONSE';
      const { next, ...records } = result;
      const page = (
        query.view === 'summary' ? policyVersionSummaryPageSchema : policyVersionReadPageSchema
      ).parse({
        ...records,
        nextCursor: nextCursor(
          list,
          next,
          authorized.sessionToken,
          authorized.actor.participantId,
          authorized.privacyDomainId,
          'policy-version',
        ),
        completeness: 'COMPLETE',
        authorizedEmpty: result.items.length === 0,
      });
      const digest = `sha256:${createHash('sha256').update(JSON.stringify(page)).digest('hex')}`;
      return responseHeaders(reply, h, digest).send(page);
    } catch (error) {
      if (
        stage === 'RESPONSE' ||
        (stage === 'READ' &&
          !(error instanceof ContractError) &&
          !(error instanceof ConfigurationRepositoryError))
      )
        request.log.error(
          { event: 'policy_version_collection_failed', stage },
          'Policy version collection unavailable',
        );
      if (error instanceof ConfigurationRepositoryError)
        return configurationProblem(reply, request, error);
      return problem(
        reply,
        error,
        String(request.headers['x-request-id'] ?? '00000000-0000-7000-8000-000000000000'),
      );
    }
  });
}
