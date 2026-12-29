import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { boundedReadMap } from './bounded-read-map.js';
import {
  ParticipantKernelError,
  type AuthenticatedActor,
  type ParticipantKernel,
} from './domain/participant-kernel.js';

export function registerAccessReviewRoutes(
  app: FastifyInstance,
  kernel: ParticipantKernel,
  helpers: {
    authenticate(value: string | undefined): Promise<AuthenticatedActor | undefined>;
    read(
      actor: AuthenticatedActor,
      privacyDomainId: string,
      resourceId: string,
      actionIntentId: string,
      participantReadScope?: 'OTHER',
      verificationProbe?: true,
    ): Promise<AuthenticatedActor | undefined>;
    problem(code: string): { code: string; status: number };
  },
) {
  app.get('/v1/participants/:participantId/access-review/:subjectId', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    const params = z
      .strictObject({ participantId: z.uuid(), subjectId: z.uuid() })
      .safeParse(request.params);
    const query = z
      .strictObject({
        after: z
          .string()
          .regex(
            /^(?:assignment|delegation):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u,
          )
          .optional(),
        limit: z.coerce.number().int().min(1).max(50).default(25),
      })
      .safeParse(request.query);
    const header = request.headers['openpc-privacy-domain-id'];
    const privacy = z
      .uuid()
      .safeParse(
        typeof header === 'string' && header.startsWith('urn:openpc:privacy-domain:')
          ? header.slice('urn:openpc:privacy-domain:'.length)
          : undefined,
      );
    if (!query.success)
      return reply.code(400).send({ error: { code: 'PC-DATA-6004', status: 400 } });
    try {
      const started = performance.now();
      const authenticated = await helpers.authenticate(request.headers.authorization);
      if (
        !params.success ||
        !privacy.success ||
        !authenticated ||
        authenticated.participantId !== params.data.participantId
      )
        throw new ParticipantKernelError('PC-IDENTITY-1008');
      const action = 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1';
      const verificationRequired = async () => {
        if (authenticated.platform) return false;
        const probe = (id: string) =>
          helpers.read(authenticated, privacy.data, id, action, 'OTHER', true);
        const subject = await probe(params.data.subjectId);
        if (!subject) return false;
        const resources = await kernel.accessReviewResources(
          subject,
          params.data.participantId,
          privacy.data,
          params.data.subjectId,
          query.data,
          true,
        );
        const admissions = await boundedReadMap(resources, async (id) => {
          const admitted = await probe(id);
          if (!admitted) throw new ParticipantKernelError('PC-IDENTITY-1008');
          return admitted;
        });
        return kernel.accessReviewNeedsVerification(
          subject,
          params.data.participantId,
          privacy.data,
          params.data.subjectId,
          query.data,
          admissions,
        );
      };
      try {
        const actor = await helpers.read(
          authenticated,
          privacy.data,
          params.data.subjectId,
          action,
        );
        if (!actor) throw new ParticipantKernelError('PC-IDENTITY-1008');
        const subjectEnd = performance.now();
        const resources = await kernel.accessReviewResources(
          actor,
          params.data.participantId,
          privacy.data,
          params.data.subjectId,
          query.data,
        );
        const discoveryEnd = performance.now();
        const admissions = await boundedReadMap(resources, async (id) => {
          const admitted = await helpers.read(authenticated, privacy.data, id, action);
          if (!admitted) throw new ParticipantKernelError('PC-IDENTITY-1008');
          return admitted;
        });
        const admissionsEnd = performance.now();
        const result = await kernel.getAccessReview(
          actor,
          params.data.participantId,
          privacy.data,
          params.data.subjectId,
          query.data,
          admissions,
        );
        process.stderr.write(
          JSON.stringify({
            event: 'access_review_read_completed',
            subjectMs: Math.round(subjectEnd - started),
            discoveryMs: Math.round(discoveryEnd - subjectEnd),
            admissionsMs: Math.round(admissionsEnd - discoveryEnd),
            finalReadMs: Math.round(performance.now() - admissionsEnd),
            resourceCount: resources.length,
          }) + '\n',
        );
        return result;
      } catch (error) {
        if (
          request.headers['openpc-read-verification'] === '1' &&
          error instanceof ParticipantKernelError &&
          error.code === 'PC-IDENTITY-1008' &&
          (await verificationRequired().catch(() => false))
        )
          return reply
            .code(403)
            .send({ error: helpers.problem('PC-AUTH-0005'), requiresStepUp: true });
        throw error;
      }
    } catch (error) {
      const problem = helpers.problem(
        error instanceof ParticipantKernelError ? error.code : 'PC-AUTH-0002',
      );
      return reply.code(problem.status).send({ error: problem });
    }
  });
}
