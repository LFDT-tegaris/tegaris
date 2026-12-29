import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

/** Recheck the context after an owner read before presenting its result. */
export async function verifySessionActor(
  actor: SimulationActor,
  contextMode: string | undefined,
  signal: AbortSignal,
) {
  if (!contextMode) throw Error('Workspace mode unavailable');
  const response = await fetch('/api/v1/ui/local-session', {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Session unavailable');
  const current = z
    .object({ authenticated: z.literal(true), contextMode: z.string() })
    .and(simulationActor)
    .parse(await response.json());
  if (current.contextMode !== contextMode || !sameSimulationActor(actor, current))
    throw Error('Workspace context changed');
}
