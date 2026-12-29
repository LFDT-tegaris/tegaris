import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { resourceRef } from './lifecycle';
import { verifySessionActor } from './verify-session-actor';
const targetsPage = z.object({
  actor: simulationActor,
  items: z.array(z.object({ targetId: resourceRef, state: z.string() })).max(25),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
const accessPage = z.object({
  actor: simulationActor,
  target: z.object({
    targetId: resourceRef,
    participantId: z.string(),
    state: z.string(),
    observedAt: z.string().datetime(),
  }),
  endpoint: z.string().url().nullable(),
});
const targetRecord = z.object({
  targetId: resourceRef,
  participantId: z.string(),
  state: z.string(),
  observedAt: z.string().datetime(),
  revision: z.string(),
  desiredGenerationDigest: z.string().nullable(),
  activeGenerationDigest: z.string().nullable(),
  xdsVersionDigest: z.string().nullable(),
});
export async function loadTargetRecord(
  actor: SimulationActor,
  target: string,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ kind: 'runtime', resourceId: target });
  const response = await fetch(`/api/v1/ui/setup-workbench?${params}`, {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Target unavailable');
  const data = z
    .object({ actor: simulationActor, result: targetRecord })
    .parse(await response.json());
  if (
    !sameSimulationActor(data.actor, actor) ||
    data.result.targetId !== `urn:openpc:resource:${target}` ||
    data.result.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Target context changed');
  const current = await fetch('/api/v1/ui/local-session', {
    cache: 'no-store',
    signal,
  });
  if (!current.ok) throw Error('Target context unavailable');
  const checked = simulationActor
    .extend({
      authenticated: z.literal(true),
      contextMode: z.literal('PARTICIPANT'),
    })
    .parse(await current.json());
  if (!sameSimulationActor(checked, actor)) throw Error('Target context changed');
  return data.result;
}
function checkedEndpoint(endpoint: string | null) {
  if (!endpoint) return null;
  const url = new URL(endpoint);
  if (url.protocol !== 'wss:' || url.username || url.password || url.search || url.hash)
    throw Error('Invalid endpoint');
  return url.href;
}
export async function loadTargetPage(
  actor: SimulationActor,
  cursor: string | null,
  signal: AbortSignal,
) {
  const query = new URLSearchParams();
  if (cursor) query.set('cursor', cursor);
  const response = await fetch(`/api/v1/ui/event-runtime-targets?${query}`, {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Targets unavailable');
  const data = targetsPage.parse(await response.json());
  if (!sameSimulationActor(data.actor, actor)) throw Error('Target context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return data;
}
export async function loadTargetAccess(
  actor: SimulationActor,
  target: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/event-runtime-access?${new URLSearchParams({ targetId: target })}`,
    { cache: 'no-store', signal },
  );
  if (!response.ok) throw Error('Target unavailable');
  const data = accessPage.parse(await response.json());
  if (
    !sameSimulationActor(data.actor, actor) ||
    data.target.targetId !== `urn:openpc:resource:${target}` ||
    data.target.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Target context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return { ...data, endpoint: checkedEndpoint(data.endpoint) };
}
