'use client';
import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

const key = 'openpc:directory-decision:v2';
const decision = z.strictObject({
  actor: simulationActor,
  approvalId: z.uuid(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/),
});
export type DirectoryDecision = z.infer<typeof decision>;
export function directoryDecisionPresent() {
  try {
    return localStorage.getItem(key) !== null;
  } catch {
    return true;
  }
}
export function readDirectoryDecision(actor: SimulationActor) {
  try {
    const raw = localStorage.getItem(key);
    if (raw === null) return { state: 'empty' as const };
    const parsed = decision.safeParse(JSON.parse(raw));
    if (!parsed.success || !sameSimulationActor(parsed.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, value: parsed.data, raw };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveDirectoryDecision(actor: SimulationActor, value: DirectoryDecision) {
  if (
    !decision.safeParse(value).success ||
    !sameSimulationActor(actor, value.actor) ||
    localStorage.getItem(key) !== null
  )
    throw Error('Original changed');
  const raw = JSON.stringify(value);
  localStorage.setItem(key, raw);
  if (localStorage.getItem(key) !== raw) throw Error('Original unavailable');
  return raw;
}
export function archiveDirectoryDecision(id: string, raw: string) {
  if (localStorage.getItem(key) !== raw) throw Error('Original changed');
  const history = `openpc:directory-decision:history:v2:${id}`;
  const existing = localStorage.getItem(history);
  if (existing !== null && existing !== raw) throw Error('History differs');
  if (existing === null) localStorage.setItem(history, raw);
  if (localStorage.getItem(history) !== raw || localStorage.getItem(key) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(key);
}
