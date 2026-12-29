'use client';
import { z } from 'zod';
import { recoverySavedReview } from './workbench-shared/lib/recovery-workflow';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
const key = 'openpc:recovery-maker:v2',
  legacy = 'openpc:recovery-workflow:v1';
const record = z.strictObject({
  actor: simulationActor,
  input: z.unknown(),
  saved: recoverySavedReview,
  pending: z.enum(['SUBMIT', 'COMMIT']).optional(),
  originalReviewToken: z.string().min(80).max(65536).optional(),
});
export type RecoveryMakerRecord = z.infer<typeof record>;
function legacyPresent() {
  const raw = localStorage.getItem(legacy);
  if (raw === null) return false;
  try {
    const parsed = z.object({ actor: simulationActor, value: z.unknown() }).parse(JSON.parse(raw));
    return parsed.value !== null;
  } catch {
    return true;
  }
}
export function recoveryMakerPresent() {
  try {
    return localStorage.getItem(key) !== null || legacyPresent();
  } catch {
    return true;
  }
}
export function readRecoveryMaker(actor: SimulationActor) {
  try {
    if (legacyPresent()) return { state: 'conflict' as const };
    const raw = localStorage.getItem(key);
    if (raw === null) return { state: 'empty' as const };
    const value = record.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, value: value.data, raw };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveRecoveryMaker(
  actor: SimulationActor,
  value: RecoveryMakerRecord,
  expected: string | null,
) {
  if (
    !record.safeParse(value).success ||
    !sameSimulationActor(value.actor, actor) ||
    legacyPresent() ||
    localStorage.getItem(key) !== expected
  )
    throw Error('Original changed');
  const raw = JSON.stringify(value);
  localStorage.setItem(key, raw);
  if (localStorage.getItem(key) !== raw) throw Error('Original unavailable');
  return raw;
}
export function archiveRecoveryMaker(id: string, raw: string) {
  if (localStorage.getItem(key) !== raw) throw Error('Original changed');
  const history = `openpc:recovery-maker:history:v2:${id}`,
    existing = localStorage.getItem(history);
  if (existing !== null && existing !== raw) throw Error('History differs');
  if (existing === null) localStorage.setItem(history, raw);
  if (localStorage.getItem(history) !== raw || localStorage.getItem(key) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(key);
}
