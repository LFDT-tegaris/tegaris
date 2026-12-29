'use client';
import { z } from 'zod';
import { savedDirectoryReview } from './workbench-shared/lib/directory-workflow';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
const key = 'openpc:directory-maker:v2',
  legacy = 'openpc:directory-workflow:v1';
const record = z.strictObject({
  actor: simulationActor,
  input: z.unknown(),
  checkerPrincipalId: z.uuid(),
  reason: z.string().min(10).max(1024),
  pending: z.enum(['PREPARE', 'SUBMIT', 'COMMIT']).optional(),
  saved: savedDirectoryReview.optional(),
  originalReviewToken: z.string().min(80).max(65536).optional(),
});
export type DirectoryMakerRecord = z.infer<typeof record>;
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
export function directoryMakerPresent() {
  try {
    return localStorage.getItem(key) !== null || legacyPresent();
  } catch {
    return true;
  }
}
export function readDirectoryMaker(actor: SimulationActor) {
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
export function saveDirectoryMaker(
  actor: SimulationActor,
  value: DirectoryMakerRecord,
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
export function archiveDirectoryMaker(id: string, raw: string) {
  if (localStorage.getItem(key) !== raw) throw Error('Original changed');
  const history = `openpc:directory-maker:history:v2:${id}`,
    previous = localStorage.getItem(history);
  if (previous !== null && previous !== raw) throw Error('History differs');
  if (previous === null) localStorage.setItem(history, raw);
  if (localStorage.getItem(history) !== raw || localStorage.getItem(key) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(key);
}
