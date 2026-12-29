import { onboardingErrors } from '../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  invitationAction,
  invitationCandidateSchema,
  invitationChangeSchema,
  invitationOperationIds,
} from './contracts/invitation-operations.js';
import {
  IdentityKernelError,
  type IdentityKernel,
  type OidcClientConfiguration,
} from './domain/identity-kernel.js';
import type { IdentityRouteHeaders, IdentityRouteHelpers } from './identity-route-helpers.js';
import { boundedReadMap } from './bounded-read-map.js';

function privacy(headers: IdentityRouteHeaders) {
  const value = z
    .string()
    .regex(/^urn:openpc:privacy-domain:[0-9a-f-]{36}$/u)
    .parse(headers['openpc-privacy-domain-id']);
  return z.uuid().parse(value.slice(-36));
}
export function registerInvitationRoutes(
  app: FastifyInstance,
  kernel: IdentityKernel,
  oidc: OidcClientConfiguration | undefined,
  helpers: IdentityRouteHelpers,
) {
  app.get('/v1/identity/invitations', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const query = z
        .strictObject({
          search: z.string().trim().max(160).default(''),
          state: z.enum(['ALL', 'PENDING', 'EXPIRED', 'REVOKED', 'ACCEPTED']).default('ALL'),
          view: z.enum(['full', 'summary']).default('full'),
          after: z.uuid().optional(),
          limit: z.coerce.number().int().min(1).max(50).default(25),
        })
        .parse(request.query);
      const actor = await helpers.authenticate(request.headers.cookie);
      const privacyDomainId = privacy(request.headers);
      if (!helpers.authorizeCollectionRead)
        throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
      const collection = await helpers.authorizeCollectionRead(actor, privacyDomainId);
      const ids = await kernel.invitationCatalogueCandidates(actor, collection, query);
      const candidateIds = ids.slice(0, query.limit + 1);
      const checked =
        query.view === 'summary'
          ? await kernel.invitationSummaries(
              actor,
              await boundedReadMap(candidateIds, async (id) => ({
                resourceId: id,
                authority: await helpers.authorizeRead(actor, privacyDomainId, id, 'MEMBERS'),
              })),
            )
          : await boundedReadMap(candidateIds, async (id) => {
              const authority = await helpers.authorizeRead(actor, privacyDomainId, id, 'MEMBERS');
              const record = await kernel.invitationReadback(actor, id, authority);
              const {
                invitationId,
                displayName,
                recipient,
                state,
                roleIntent,
                createdAt,
                expiresAt,
              } = record;
              return {
                invitationId,
                displayName,
                recipient: recipient.email ?? recipient.subject ?? '',
                state,
                roleId: roleIntent.roleId ?? null,
                createdAt,
                expiresAt,
              };
            });
      await kernel.fencePrincipalCatalogue(actor, collection);
      const items = checked.slice(0, query.limit);
      return {
        items,
        nextCursor: checked.length > query.limit ? items.at(-1)!.invitationId : null,
      };
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });
  app.get('/v1/identity/invitation-proposal-summaries', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const query = z
        .strictObject({
          digests: z.string().min(1).max(3600),
          approvalRequestIds: z.string().min(1).max(1900),
        })
        .parse(request.query);
      const digests = query.digests.split(','),
        ids = query.approvalRequestIds.split(',');
      if (
        digests.length > 50 ||
        ids.length !== digests.length ||
        new Set(ids).size !== ids.length ||
        digests.some(
          (v) =>
            !z
              .string()
              .regex(/^sha256:[0-9a-f]{64}$/u)
              .safeParse(v).success,
        ) ||
        ids.some((v) => !z.uuid().safeParse(v).success)
      )
        throw new IdentityKernelError('PC-IDENTITY-1009');
      const actor = await helpers.authenticate(request.headers.cookie),
        privacyDomainId = privacy(request.headers);
      const results = await boundedReadMap(
        digests.map((digest, index) => ({ digest, approvalRequestId: ids[index]! })),
        async ({ digest, approvalRequestId }) => {
          try {
            const resourceId = await kernel.resolveInvitationProposalResource(
              actor,
              privacyDomainId,
              digest,
              { approvalRequestId },
            );
            const authority = await helpers.authorizeRead(
              actor,
              privacyDomainId,
              resourceId,
              'MEMBERS',
            );
            return await kernel.invitationProposalSummary(
              actor,
              resourceId,
              authority,
              digest,
              approvalRequestId,
            );
          } catch (error) {
            if (error instanceof IdentityKernelError && error.code === 'PC-IDENTITY-1008')
              return undefined;
            throw error;
          }
        },
      );
      const items = results.filter((item) => item !== undefined);
      return { items };
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });
  app.get('/v1/identity/invitation-proposals/:digest', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const { digest } = z
        .strictObject({ digest: z.string().regex(/^sha256:[0-9a-f]{64}$/u) })
        .parse(request.params);
      const binding = z
        .union([
          z.strictObject({ approvalRequestId: z.uuid() }),
          z.strictObject({
            expectedRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
            makerPrincipalId: z.uuid(),
          }),
        ])
        .parse(request.query);
      const actor = await helpers.authenticate(request.headers.cookie),
        privacyDomainId = privacy(request.headers);
      const resourceId = await kernel.resolveInvitationProposalResource(
        actor,
        privacyDomainId,
        digest,
        binding,
      );
      const authority = await helpers.authorizeRead(actor, privacyDomainId, resourceId, 'MEMBERS');
      return await kernel.invitationProposal(actor, resourceId, authority, digest, binding);
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });
  app.get('/v1/identity/invitations/:invitationId', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const { invitationId } = z.strictObject({ invitationId: z.uuidv7() }).parse(request.params);
      const actor = await helpers.authenticate(request.headers.cookie);
      const authority = await helpers.authorizeRead(
        actor,
        privacy(request.headers),
        invitationId,
        'MEMBERS',
      );
      return {
        effect: await kernel.invitationReadback(actor, invitationId, authority),
      };
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });
  app.post('/v1/identity/invitations/prepare', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const change = invitationChangeSchema.parse(request.body);
      const actor = await helpers.authenticate(request.headers.cookie),
        privacyDomainId = privacy(request.headers);
      const expectedRevision = z
        .string()
        .regex(/^(?:0|[1-9][0-9]*)$/u)
        .parse(request.headers['x-openpc-aggregate-version']);
      const current =
        change.mutation === 'CREATE'
          ? undefined
          : await kernel.invitationReadback(
              actor,
              change.invitationId,
              await helpers.authorizeRead(actor, privacyDomainId, change.invitationId, 'MEMBERS'),
            );
      if (change.mutation === 'CREATE' && !oidc) throw new IdentityKernelError('PC-IDENTITY-1004');
      if ((current?.revision ?? '0') !== expectedRevision)
        throw new IdentityKernelError('PC-IDENTITY-1001');
      if (current?.state === 'REVOKED' || current?.state === 'ACCEPTED')
        throw new IdentityKernelError('PC-IDENTITY-1002');
      if (
        change.mutation === 'RESEND' &&
        (!oidc ||
          current!.recipient.issuer !== oidc.issuer ||
          current!.recipient.audience !== oidc.clientId)
      )
        throw new IdentityKernelError('PC-IDENTITY-1002');
      const roleId =
        change.mutation === 'REVOKE'
          ? undefined
          : change.mutation === 'CREATE'
            ? change.intendedRoleId
            : current!.roleIntent.roleId;
      const roleAuthority =
        roleId === undefined
          ? undefined
          : await helpers.authorizeRead(actor, privacyDomainId, roleId, 'ROLES');
      const roleSnapshot =
        roleId && roleAuthority
          ? await kernel.invitationRoleSnapshot(actor, roleId, roleAuthority)
          : undefined;
      const candidate = invitationCandidateSchema.parse({
        change,
        expectedRevision,
        issuer: current?.recipient.issuer ?? oidc!.issuer,
        audience: current?.recipient.audience ?? oidc!.clientId,
        ...(roleSnapshot ? { roleSnapshot } : {}),
      });
      const actionIntentId = invitationAction(candidate),
        catalogOperationId = invitationOperationIds[change.mutation];
      const prepared = await helpers.prepare(
        actor,
        request.headers,
        actionIntentId,
        catalogOperationId,
        change.invitationId,
        candidate,
        true,
      );
      return reply.code(202).send({
        state: 'PREPARED',
        candidate,
        candidateDigest: prepared.digest,
        expectedRevision: prepared.aggregateVersion,
        resourceId: change.invitationId,
        actionIntentId,
        catalogOperationId,
      });
    } catch (error) {
      return helpers.problem(reply, error);
    }
  });
  app.post('/v1/identity/invitations/mutate', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    let stage = 'candidate';
    try {
      const candidate = invitationCandidateSchema.parse(request.body),
        change = candidate.change;
      if (candidate.expectedRevision !== request.headers['x-openpc-aggregate-version'])
        throw new IdentityKernelError('PC-IDENTITY-1001');
      if (
        change.mutation !== 'REVOKE' &&
        (!oidc || candidate.issuer !== oidc.issuer || candidate.audience !== oidc.clientId)
      )
        throw new IdentityKernelError('PC-IDENTITY-1002');
      stage = 'authenticate';
      const actor = await helpers.authenticate(request.headers.cookie),
        privacyDomainId = privacy(request.headers);
      const current =
        change.mutation === 'CREATE'
          ? undefined
          : await kernel.invitationReadback(
              actor,
              change.invitationId,
              await helpers.authorizeRead(actor, privacyDomainId, change.invitationId, 'MEMBERS'),
            );
      stage = 'role-authority';
      const roleId =
        change.mutation === 'REVOKE'
          ? undefined
          : change.mutation === 'CREATE'
            ? change.intendedRoleId
            : current!.roleIntent.roleId;
      const roleAuthority = roleId
        ? await helpers.authorizeRead(actor, privacyDomainId, roleId, 'ROLES')
        : undefined;
      stage = 'mutation-authorization';
      const authorized = await helpers.authorize(
        actor,
        request.headers,
        invitationAction(candidate),
        invitationOperationIds[change.mutation],
        change.invitationId,
        candidate,
      );
      stage = 'commit';
      return {
        effect: await kernel.mutateInvitation(authorized, candidate, roleAuthority),
      };
    } catch (error) {
      const databaseCode =
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        typeof error.code === 'string' &&
        /^[0-9A-Z]{5}$/u.test(error.code)
          ? error.code
          : undefined;
      process.stderr.write(
        `${JSON.stringify({ boundary: 'invitation_mutation', stage, code: error instanceof IdentityKernelError ? error.code : 'UNAVAILABLE', databaseCode, errorType: error instanceof Error ? error.name : 'unknown' })}\n`,
      );
      return helpers.problem(reply, error);
    }
  });
}
