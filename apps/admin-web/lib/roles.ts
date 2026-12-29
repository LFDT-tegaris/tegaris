import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { throwParticipantReadVerification } from './participant-read-verification';
export const roleSummary = z.object({
  id: z.uuid(),
  participantId: z.uuid(),
  roleId: z.string().regex(/^urn:openpc:role:[0-9a-f-]{36}$/),
  displayName: z.string().min(1).max(160),
  state: z.enum(['ACTIVE', 'ARCHIVED']),
  roleClass: z.string().optional(),
});
export const roleRecord = roleSummary.extend({
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/),
  actionIntentIds: z.array(z.string()).max(256),
  permissionOperationIds: z.array(z.string()).max(256).optional(),
  runtimeCapabilityIds: z.array(z.string()).max(7).optional(),
  origin: z.enum(['GOVERNED', 'MIGRATED_ASSIGNMENT', 'BOOTSTRAP']).optional(),
});
const pageSchema = z.object({
  actor: simulationActor,
  items: z.array(z.object({ effect: roleSummary })).max(25),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
  observedAt: z.string().datetime(),
});
const detailSchema = z.object({
  actor: simulationActor,
  effect: z.object({ effect: roleRecord }),
});
const summaryDetailSchema = z.object({
  actor: simulationActor,
  effect: z.object({ effect: roleSummary }),
});
async function read(url: string, signal: AbortSignal) {
  const response = await fetch(url, { cache: 'no-store', signal });
  if (!response.ok) throw Error('Role read unavailable');
  return response.json();
}
function verify(actor: SimulationActor, role: z.infer<typeof roleSummary>) {
  return role.participantId === actor.participantId && role.roleId === `urn:openpc:role:${role.id}`;
}
export async function loadRoles(
  actor: SimulationActor,
  search: string,
  state: string,
  cursor: string | null,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ search, state, limit: '25', view: 'summary' });
  if (cursor) params.set('cursor', cursor);
  const page = pageSchema.parse(await read(`/api/v1/ui/role-catalogue?${params}`, signal));
  if (
    !sameSimulationActor(actor, page.actor) ||
    page.items.some(({ effect }) => !verify(actor, effect)) ||
    page.authorizedEmpty !== (page.items.length === 0 && page.nextCursor === null)
  )
    throw Error('Role context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return page;
}
export async function loadRole(actor: SimulationActor, id: string, signal: AbortSignal) {
  const params = new URLSearchParams({ read: 'resource', roleId: id });
  const response = await fetch(`/api/v1/ui/role-workbench?${params}`, {
    cache: 'no-store',
    signal,
  });
  await throwParticipantReadVerification(response, actor, id);
  if (!response.ok) throw Error('Role read unavailable');
  const page = detailSchema.parse(await response.json());
  if (
    !sameSimulationActor(actor, page.actor) ||
    !verify(actor, page.effect.effect) ||
    page.effect.effect.id !== id
  )
    throw Error('Role context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return page.effect.effect;
}
export async function loadRoleSummary(actor: SimulationActor, id: string, signal: AbortSignal) {
  const params = new URLSearchParams({ read: 'resource', roleId: id, view: 'summary' });
  const page = summaryDetailSchema.parse(await read(`/api/v1/ui/role-workbench?${params}`, signal));
  if (
    !sameSimulationActor(actor, page.actor) ||
    !verify(actor, page.effect.effect) ||
    page.effect.effect.id !== id
  )
    throw Error('Role context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return page.effect.effect;
}
