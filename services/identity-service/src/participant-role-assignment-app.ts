import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';

import { onboardingErrors } from '../../../packages/security-kernel/src/onboarding-identifiers.js';
import { IdentityKernel, IdentityKernelError } from './domain/identity-kernel.js';
import { previewParticipantRoleAssignment } from './domain/participant-role-assignment-preview.js';

const previewRequest = z.strictObject({
  sessionToken: z.string().min(1).max(512),
  privacyDomainId: z.uuidv7(),
  principalId: z.uuidv7(),
  roleId: z.uuidv7(),
});

/** Internal preview returns an exact candidate but neither persists nor signs it. */
export function registerParticipantRoleAssignmentPreview(
  app: FastifyInstance,
  pool: Pool,
  kernel: IdentityKernel,
  authorized: (header: string | undefined) => boolean,
) {
  app.post('/internal/v1/local/participant-role-assignments/preview', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    if (!authorized(request.headers.authorization))
      return reply.code(403).send({ code: onboardingErrors.invalidAuthentication });
    const body = previewRequest.safeParse(request.body);
    if (!body.success) return reply.code(422).send({ code: onboardingErrors.unavailableAuthority });
    try {
      return { candidate: await previewParticipantRoleAssignment(pool, kernel, body.data) };
    } catch (error) {
      request.log.warn(
        {
          boundary: 'participant_role_assignment_preview',
          code: error instanceof IdentityKernelError ? error.code : 'UNAVAILABLE',
        },
        'Role-assignment preview denied',
      );
      return reply.code(403).send({ code: onboardingErrors.unavailableAuthority });
    }
  });
}
