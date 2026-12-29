'use client';
import { z } from 'zod';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
export const protectedDeliveryKey = 'openpc:protected-proof-delivery:v1';
const original = z.strictObject({
  actor: simulationActor,
  accessId: z.uuidv7(),
  actorKey: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  accessDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  requestKey: z.uuid(),
});
export type ProtectedDeliveryOriginal = z.infer<typeof original>;
export function protectedDeliveryPresent() {
  try {
    return localStorage.getItem(protectedDeliveryKey) !== null;
  } catch {
    return true;
  }
}
export function readProtectedDelivery(actor: SimulationActor) {
  try {
    const raw = localStorage.getItem(protectedDeliveryKey);
    if (raw === null) return { state: 'empty' as const };
    const value = original.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, raw, value: value.data };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveProtectedDelivery(value: ProtectedDeliveryOriginal) {
  if (!original.safeParse(value).success || localStorage.getItem(protectedDeliveryKey) !== null)
    throw Error('Original changed');
  const raw = JSON.stringify(value);
  localStorage.setItem(protectedDeliveryKey, raw);
  if (localStorage.getItem(protectedDeliveryKey) !== raw) throw Error('Original unavailable');
  return raw;
}
export function archiveProtectedDelivery(raw: string, operationId: string) {
  if (localStorage.getItem(protectedDeliveryKey) !== raw) throw Error('Original changed');
  const key = `openpc:protected-proof-delivery-history:v1:${operationId}`,
    previous = localStorage.getItem(key);
  if (previous !== null && previous !== raw) throw Error('History differs');
  if (previous === null) localStorage.setItem(key, raw);
  if (localStorage.getItem(key) !== raw || localStorage.getItem(protectedDeliveryKey) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(protectedDeliveryKey);
}
