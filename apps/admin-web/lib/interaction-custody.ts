'use client';
import { z } from 'zod';
import { redacted } from './deployment-transaction';
import { interactionKind } from './interaction-review';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { interactionOriginalKey } from './transaction-custody-keys';
export { interactionOriginalKey };
const original = z.strictObject({
  actor: simulationActor,
  kind: interactionKind,
  phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING']),
  requestKey: z.uuid(),
  reviewToken: z
    .string()
    .min(80)
    .max(6 * 1024 * 1024),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  candidate: z.record(z.string(), z.unknown()),
  redactedFields: z.array(redacted),
  reason: z.string().min(1).max(1024),
  checkerId: z.uuidv7().optional(),
  approvalId: z.uuidv7().optional(),
});
export type InteractionOriginal = z.infer<typeof original>;
export function legacyInteractionPresent() {
  try {
    for (const storage of [localStorage, sessionStorage])
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        if (!key?.startsWith('openpc:transaction-workbench:v1:cigl')) continue;
        const raw = storage.getItem(key);
        if (raw === null) continue;
        const parsed = z
          .object({
            actor: simulationActor,
            value: z
              .object({ reviewToken: z.string().optional(), approvalId: z.string().optional() })
              .passthrough(),
          })
          .safeParse(JSON.parse(raw));
        if (!parsed.success || parsed.data.value.reviewToken || parsed.data.value.approvalId)
          return true;
      }
    return false;
  } catch {
    return true;
  }
}
export function interactionOriginalPresent() {
  try {
    return localStorage.getItem(interactionOriginalKey) !== null || legacyInteractionPresent();
  } catch {
    return true;
  }
}
export function readInteractionOriginal(actor: SimulationActor) {
  try {
    if (legacyInteractionPresent()) return { state: 'conflict' as const };
    const raw = localStorage.getItem(interactionOriginalKey);
    if (raw === null) return { state: 'empty' as const };
    const value = original.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, value: value.data, raw };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveInteractionOriginal(
  actor: SimulationActor,
  value: InteractionOriginal,
  expected: string | null,
) {
  if (
    !original.safeParse(value).success ||
    !sameSimulationActor(value.actor, actor) ||
    legacyInteractionPresent() ||
    localStorage.getItem(interactionOriginalKey) !== expected
  )
    throw Error('Original changed');
  const raw = JSON.stringify(value);
  localStorage.setItem(interactionOriginalKey, raw);
  if (localStorage.getItem(interactionOriginalKey) !== raw) throw Error('Original unavailable');
  return raw;
}
export function archiveInteractionOriginal(id: string, raw: string) {
  if (localStorage.getItem(interactionOriginalKey) !== raw) throw Error('Original changed');
  const history = `openpc:interaction-history:v2:${id}`,
    existing = localStorage.getItem(history);
  if (existing !== null && existing !== raw) throw Error('History differs');
  if (existing === null) localStorage.setItem(history, raw);
  if (localStorage.getItem(history) !== raw || localStorage.getItem(interactionOriginalKey) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(interactionOriginalKey);
}
