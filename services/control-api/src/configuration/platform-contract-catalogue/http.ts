import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  platformCatalogueWireBodyBytes,
  platformContractCatalogueReads,
  platformContractCatalogueCollections,
  platformContractCatalogueOperationRead,
} from '../../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import { platformCatalogueCollectionQuery } from './collection.js';
import { adoptionCandidateQuery } from './adoption-candidates.js';
import { OperationRepository } from '../repositories/operations.js';
import { commonHeaders, token, idFromUrn } from '../governed-mutation-http.js';
import { resourceUrnSchema } from '../resource-contracts.js';
import { sha256 } from '../digest.js';
import { configurationProblem } from '../problem.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';
import {
  governedResourceMutation,
  governedResourceProposal,
  type ResourceApiOptions,
} from '../governed-mutation-http.js';
import { PlatformContractCatalogueRepository } from './repository.js';
import {
  importPlatformAbiSchema,
  createPlatformContractSchema,
  createPlatformVersionSchema,
  createPlatformAllocationSchema,
  changePlatformAllocationSchema,
  changePlatformVersionAvailabilitySchema,
} from './contracts.js';

export function registerPlatformContractCatalogueRoutes(
  app: FastifyInstance,
  options: ResourceApiOptions,
) {
  const repository = new PlatformContractCatalogueRepository(
    options.pool,
    options.identityRuntimeVerifier,
  );
  const operations = new OperationRepository(options.pool);
  app.get('/api/v1/platform/contract-versions/:id/adoption-candidates', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const sessionToken = token(request);
      if (!sessionToken) throw new ConfigurationRepositoryError('PC-AUTH-0003');
      const headers = commonHeaders(request, false);
      const query = adoptionCandidateQuery.parse(request.query);
      const { id } = z.strictObject({ id: resourceUrnSchema }).parse(request.params);
      const resourceId = idFromUrn(id);
      const operation = platformContractCatalogueReads.find(
        (x) => x.catalogOperationId === 'CFG-OP-PLATFORM-READ-VERSION',
      )!;
      const authorization = await options.authorizer.authorize({
        ...headers,
        sessionToken,
        ...operation,
        resourceId,
        proposedMutation: {
          candidate: { platformContextId: query.platformContextId },
          expectedRevision: '0',
        },
        candidateDigest: sha256({ resourceId, query }),
        makerCheckerRequired: false,
        stepUpRequired: false,
      });
      if (
        authorization.participantId !== headers.participantId ||
        (headers.privacyDomainId !== undefined &&
          authorization.privacyDomainId !== headers.privacyDomainId)
      )
        throw new ConfigurationRepositoryError('PC-AUTH-0005');
      return reply.send(
        await repository.adoptionCandidates(
          { authorization, ...operation, resourceId, platformContextId: query.platformContextId },
          query,
        ),
      );
    } catch (error) {
      return configurationProblem(
        reply,
        request,
        error instanceof z.ZodError ? new ConfigurationRepositoryError('PC-DATA-6004') : error,
      );
    }
  });
  app.get('/api/v1/platform/operations/:id', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const sessionToken = token(request);
      if (!sessionToken) throw new ConfigurationRepositoryError('PC-AUTH-0003');
      const headers = commonHeaders(request, false);
      const { platformContextId } = z
        .strictObject({ platformContextId: z.uuid() })
        .parse(request.query);
      const { id: resourceId } = z.strictObject({ id: z.uuidv7() }).parse(request.params);
      const operation = platformContractCatalogueOperationRead;
      const authorization = await options.authorizer.authorize({
        ...headers,
        sessionToken,
        catalogOperationId: operation.catalogOperationId,
        actionIntentId: operation.actionIntentId,
        resourceId,
        proposedMutation: { candidate: { platformContextId }, expectedRevision: '0' },
        candidateDigest: sha256({ platformContextId, resourceId }),
        makerCheckerRequired: false,
        stepUpRequired: false,
      });
      if (
        authorization.participantId !== headers.participantId ||
        (headers.privacyDomainId !== undefined &&
          authorization.privacyDomainId !== headers.privacyDomainId)
      )
        throw new ConfigurationRepositoryError('PC-AUTH-0005');
      return reply.send(
        await operations.get({ authorization, ...operation, resourceId, platformContextId }),
      );
    } catch (error) {
      return configurationProblem(
        reply,
        request,
        error instanceof z.ZodError ? new ConfigurationRepositoryError('PC-DATA-6004') : error,
      );
    }
  });
  const register = <T extends { actionIntentId: string; actionIntentDigest: string }>(
    path: string,
    operation: import('../../../../../packages/security-kernel/src/configuration-operations.js').ConfigurationMutationOperationId,
    parser: import('zod').z.ZodType<T>,
    write: (
      context: import('../persistence/types.js').MutationContext,
      body: T,
    ) => Promise<unknown>,
  ) => {
    const routeOptions =
      operation === 'CFG-OP-PLATFORM-IMPORT-ABI'
        ? { bodyLimit: platformCatalogueWireBodyBytes }
        : {};
    app.post(path, routeOptions, governedResourceMutation(options, operation, parser, write));
    app.post(
      `${path}/proposals`,
      routeOptions,
      governedResourceProposal(options, operation, parser),
    );
  };
  for (const operation of platformContractCatalogueReads) {
    const collection =
      operation.table === 'platform_abi_artifact'
        ? 'abi-artifacts'
        : operation.table === 'platform_contract'
          ? 'contracts'
          : operation.table === 'platform_contract_version'
            ? 'contract-versions'
            : 'contract-allocations';
    app.get(`/api/v1/platform/${collection}/:id`, async (request, reply) => {
      reply.header('Cache-Control', 'no-store');
      try {
        const sessionToken = token(request);
        if (!sessionToken) throw new ConfigurationRepositoryError('PC-AUTH-0003');
        const headers = commonHeaders(request, false);
        const { platformContextId } = z
          .strictObject({ platformContextId: z.uuid() })
          .parse(request.query);
        const { id } = z.strictObject({ id: resourceUrnSchema }).parse(request.params);
        const resourceId = idFromUrn(id);
        const authorization = await options.authorizer.authorize({
          ...headers,
          sessionToken,
          catalogOperationId: operation.catalogOperationId,
          proposedMutation: { candidate: { platformContextId }, expectedRevision: '0' },
          actionIntentId: operation.actionIntentId,
          resourceId,
          candidateDigest: sha256({ platformContextId, resourceId }),
          makerCheckerRequired: false,
          stepUpRequired: false,
        });
        if (
          authorization.participantId !== headers.participantId ||
          (headers.privacyDomainId !== undefined &&
            authorization.privacyDomainId !== headers.privacyDomainId)
        )
          throw new ConfigurationRepositoryError('PC-AUTH-0005');
        return reply.send(
          await repository.read(
            { authorization, ...operation, resourceId, platformContextId },
            platformContextId,
          ),
        );
      } catch (error) {
        return configurationProblem(
          reply,
          request,
          error instanceof z.ZodError ? new ConfigurationRepositoryError('PC-DATA-6004') : error,
        );
      }
    });
  }
  for (const operation of platformContractCatalogueCollections) {
    const collection =
      operation.table === 'platform_abi_artifact'
        ? 'abi-artifacts'
        : operation.table === 'platform_contract'
          ? 'contracts'
          : operation.table === 'platform_contract_version'
            ? 'contract-versions'
            : 'contract-allocations';
    app.get(`/api/v1/platform/${collection}`, async (request, reply) => {
      reply.header('Cache-Control', 'no-store');
      try {
        const sessionToken = token(request);
        if (!sessionToken) throw new ConfigurationRepositoryError('PC-AUTH-0003');
        const headers = commonHeaders(request, false);
        const query = platformCatalogueCollectionQuery.parse(request.query);
        const resourceId = query.platformContextId;
        const authorization = await options.authorizer.authorize({
          ...headers,
          sessionToken,
          catalogOperationId: operation.catalogOperationId,
          proposedMutation: {
            candidate: { platformContextId: query.platformContextId },
            expectedRevision: '0',
          },
          actionIntentId: operation.actionIntentId,
          resourceId,
          candidateDigest: sha256({ actionIntentId: operation.actionIntentId, query }),
          makerCheckerRequired: false,
          stepUpRequired: false,
        });
        if (
          authorization.participantId !== headers.participantId ||
          (headers.privacyDomainId !== undefined &&
            authorization.privacyDomainId !== headers.privacyDomainId)
        )
          throw new ConfigurationRepositoryError('PC-AUTH-0005');
        return reply.send(
          await repository.list(
            { authorization, ...operation, resourceId, platformContextId: query.platformContextId },
            query,
          ),
        );
      } catch (error) {
        return configurationProblem(
          reply,
          request,
          error instanceof z.ZodError ? new ConfigurationRepositoryError('PC-DATA-6004') : error,
        );
      }
    });
  }
  register(
    '/api/v1/platform/abi-artifacts',
    'CFG-OP-PLATFORM-IMPORT-ABI',
    importPlatformAbiSchema,
    repository.importAbi.bind(repository),
  );
  register(
    '/api/v1/platform/contracts',
    'CFG-OP-PLATFORM-CREATE-CONTRACT',
    createPlatformContractSchema,
    repository.createContract.bind(repository),
  );
  register(
    '/api/v1/platform/contract-versions',
    'CFG-OP-PLATFORM-CREATE-VERSION',
    createPlatformVersionSchema,
    repository.createVersion.bind(repository),
  );
  register(
    '/api/v1/platform/contract-version-availability-changes',
    'CFG-OP-PLATFORM-CHANGE-VERSION-AVAILABILITY',
    changePlatformVersionAvailabilitySchema,
    repository.changeVersionAvailability.bind(repository),
  );
  register(
    '/api/v1/platform/contract-allocations',
    'CFG-OP-PLATFORM-CREATE-ALLOCATION',
    createPlatformAllocationSchema,
    repository.createAllocation.bind(repository),
  );
  register(
    '/api/v1/platform/contract-allocation-changes',
    'CFG-OP-PLATFORM-CHANGE-ALLOCATION',
    changePlatformAllocationSchema,
    repository.changeAllocation.bind(repository),
  );
}
