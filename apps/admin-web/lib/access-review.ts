import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { accessReviewRolesPage } from './workbench-shared/lib/access-review';
import { verifySessionActor } from './verify-session-actor';
import { throwParticipantReadVerification } from './participant-read-verification';
const grant = z.object({
  id: z.uuid(),
  participantId: z.uuid(),
  privacyDomainIds: z.array(z.uuid()).length(1),
  principalId: z.uuid().optional(),
  granteeId: z.uuid().optional(),
  state: z.string(),
  roleId: z
    .string()
    .regex(/^urn:openpc:role:[0-9a-f-]{36}$/)
    .optional(),
  validUntil: z.string().datetime().nullable().optional(),
});
const item = z.object({
  grant: z.object({ effect: grant, revision: z.string() }),
  assignmentId: z.uuid(),
  envelopeId: z.uuid(),
  envelopeEpoch: z.string(),
  ancestry: z
    .array(
      z.object({
        id: z.uuid(),
        kind: z.enum(['assignment', 'delegation']),
        revision: z.string(),
        state: z.string(),
      }),
    )
    .min(1)
    .max(33),
  constraints: z.object({
    participantId: z.uuid(),
    privacyDomainIds: z.array(z.uuid()).length(1),
    actionIntentIds: z.array(z.string()).max(256),
    resourceIds: z.array(z.string()).max(256),
    riskClasses: z.array(z.string()).max(256),
    validFrom: z.string().datetime(),
    validUntil: z.string().datetime().nullable(),
    makerCheckerRequired: z.boolean(),
    stepUpRequired: z.boolean(),
  }),
  current: z.boolean(),
  reasons: z.array(z.string()).max(16),
});
const result = z.object({
  actor: simulationActor,
  page: z.object({
    authoritative: z.literal(false),
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    subject: z.object({ id: z.uuid(), kind: z.string(), state: z.string() }),
    observedAt: z.string().datetime(),
    items: z.array(item).max(25),
    nextCursor: z
      .string()
      .regex(/^(?:assignment|delegation):[0-9a-f-]{36}$/)
      .nullable(),
    completeness: z.enum(['COMPLETE', 'MORE']),
    authorizedEmpty: z.boolean(),
    decisionBoundary: z.literal('CURRENT_GRANT_INTERSECTION_REQUIRES_LIVE_REQUEST_AUTHORIZATION'),
  }),
});
export async function loadAccessReview(
  actor: SimulationActor,
  subjectId: string,
  cursor: string | null,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ subjectId, limit: '25' });
  if (cursor) params.set('after', cursor);
  const response = await fetch(`/api/v1/ui/access-review?${params}`, {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Access review unavailable');
  const value = result.parse(await response.json()),
    page = value.page;
  if (
    !sameSimulationActor(actor, value.actor) ||
    page.participantId !== actor.participantId ||
    page.privacyDomainId !== actor.privacyDomainId ||
    page.subject.id !== subjectId ||
    page.authorizedEmpty !== (page.items.length === 0) ||
    (page.completeness === 'MORE') !== (page.nextCursor !== null) ||
    page.items.some(
      ({ grant: { effect }, constraints, ancestry, assignmentId, current, reasons }) =>
        effect.participantId !== actor.participantId ||
        effect.privacyDomainIds[0] !== actor.privacyDomainId ||
        constraints.participantId !== actor.participantId ||
        constraints.privacyDomainIds[0] !== actor.privacyDomainId ||
        (effect.principalId === undefined) === (effect.granteeId === undefined) ||
        (effect.principalId ?? effect.granteeId) !== subjectId ||
        current !== (reasons.length === 0) ||
        ancestry[0]?.id !== assignmentId ||
        ancestry.at(-1)?.id !== effect.id,
    )
  )
    throw Error('Access review context changed');
  const sessionResponse = await fetch('/api/v1/ui/local-session', {
    cache: 'no-store',
    signal,
  });
  if (!sessionResponse.ok) throw Error('Access review context unavailable');
  const current = simulationActor
    .extend({
      authenticated: z.literal(true),
      contextMode: z.literal('PARTICIPANT'),
    })
    .parse(await sessionResponse.json());
  if (!sameSimulationActor(current, actor)) throw Error('Access review context changed');
  return page;
}

/** Read only direct roles while retaining the owner's authority-page cursor. */
export async function loadPrincipalRoles(
  actor: SimulationActor,
  subjectId: string,
  cursor: string | null,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ subjectId, limit: '10', view: 'roles' });
  if (cursor) params.set('after', cursor);
  const response = await fetch(`/api/v1/ui/access-review?${params}`, { cache: 'no-store', signal });
  await throwParticipantReadVerification(response, actor, subjectId);
  if (!response.ok) throw Error('Access review unavailable');
  const value = z
    .object({ actor: simulationActor, page: accessReviewRolesPage })
    .parse(await response.json());
  const page = value.page;
  if (
    !sameSimulationActor(actor, value.actor) ||
    page.participantId !== actor.participantId ||
    page.privacyDomainId !== actor.privacyDomainId ||
    page.subjectId !== subjectId ||
    page.items.length > 10
  )
    throw Error('Access review context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return page;
}
