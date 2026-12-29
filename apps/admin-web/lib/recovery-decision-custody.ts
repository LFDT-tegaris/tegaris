'use client';
import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
const key = 'openpc:recovery-decision:v2';
const decision = z.strictObject({
  actor: simulationActor,
  approvalId: z.uuid(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/),
});
export type RecoveryDecision = z.infer<typeof decision>;
export function recoveryDecisionPresent() {
  try {
    return localStorage.getItem(key) !== null;
  } catch {
    return true;
  }
}
export function readRecoveryDecision(actor: SimulationActor) {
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
export function saveRecoveryDecision(actor: SimulationActor, value: RecoveryDecision) {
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
export function archiveRecoveryDecision(id: string, raw: string) {
  if (localStorage.getItem(key) !== raw) throw Error('Original changed');
  const history = `openpc:recovery-decision:history:v2:${id}`,
    existing = localStorage.getItem(history);
  if (existing !== null && existing !== raw) throw Error('History differs');
  if (existing === null) localStorage.setItem(history, raw);
  if (localStorage.getItem(history) !== raw || localStorage.getItem(key) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(key);
}
