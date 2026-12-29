import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { onboardingErrors } from '../../../packages/security-kernel/src/onboarding-identifiers.js';
import { runtimePublicationReadAction } from '../../../packages/security-kernel/src/runtime-identity-profiles.js';
import { sessionTokenFromCookie, sameOrigin } from './identity-http-session.js';
import { IdentityKernel, IdentityKernelError } from './domain/identity-kernel.js';
import { authorizeLocalPolicyAction } from './domain/policy-authorization.js';
import { localOperationId } from './domain/local-operation-id.js';
import type { RuntimeSnapshotPublisher } from './domain/runtime-snapshot-publisher.js';
import { runScopedTransaction } from './db/scoped-transaction.js';

const requestBody = z.strictObject({ targetRuntimeId: z.uuidv7() });
/** Explicit initial source publication before any RPC lease. Publishing derived
 * current state grants nothing and does not claim target activation. */
export function registerRuntimePublicationRoutes(
  app: FastifyInstance,
  pool: Pool,
  kernel: IdentityKernel,
  publisher: RuntimeSnapshotPublisher,
  trustKeyFile: string,
) {
  app.post('/api/v1/identity/runtime-publications', async (request, reply) => {
    reply.header('cache-control', 'no-store');
    const body = requestBody.safeParse(request.body);
    const origin = sameOrigin(request.headers),
      csrf = request.headers['x-csrf-token'];
    const sessionToken = sessionTokenFromCookie(request.headers.cookie);
    if (!body.success || !origin || typeof csrf !== 'string' || !sessionToken)
      return reply.code(400).send({ code: onboardingErrors.unavailableAuthority });
    try {
      const session = await kernel.sessionSnapshot(sessionToken);
      if (session.contextMode !== 'PARTICIPANT' || !session.privacyDomainId)
        throw new IdentityKernelError(onboardingErrors.invalidSession);
      await kernel.verifyCsrf(
        sessionToken,
        runtimePublicationReadAction,
        origin.origin,
        origin.host,
        csrf,
      );
      const authorizationRequest = {
        sessionToken,
        privacyDomainId: session.privacyDomainId,
        actionIntentId: runtimePublicationReadAction,
        resourceId: body.data.targetRuntimeId,
        stepUpRequired: true,
      };
      const authority = await authorizeLocalPolicyAction(pool, kernel, authorizationRequest);
      const result = await runScopedTransaction(
        pool,
        {
          participantId: session.participantId,
          privacyDomainId: session.privacyDomainId,
          actionIntentId: runtimePublicationReadAction,
        },
        localOperationId,
        (client) =>
          publisher.prepareForAdministrator(
            client,
            session.participantId,
            {
              privacyDomainId: session.privacyDomainId!,
              targetRuntimeId: body.data.targetRuntimeId,
            },
            {
              ...authority,
              privacyDomainId: session.privacyDomainId!,
              actionIntentId: runtimePublicationReadAction,
              resourceId: body.data.targetRuntimeId,
            },
            { authorization: authority, request: authorizationRequest, trustKeyFile },
          ),
      );
      request.log.info(
        {
          operation: 'runtime-source-publication',
          targetRuntimeId: body.data.targetRuntimeId,
          snapshotId: result.snapshotId,
          outcome: 'PREPARED',
        },
        'Runtime authority source prepared',
      );
      return { status: 'SOURCE_PREPARED', ...result };
    } catch (error) {
      request.log.warn(
        {
          operation: 'runtime-source-publication',
          targetRuntimeId: body.data.targetRuntimeId,
          category: error instanceof IdentityKernelError ? error.code : 'SOURCE_UNAVAILABLE',
        },
        'Runtime authority source unavailable',
      );
      return reply.code(error instanceof IdentityKernelError ? 403 : 409).send({
        code:
          error instanceof IdentityKernelError ? error.code : onboardingErrors.unavailableAuthority,
      });
    }
  });
}
