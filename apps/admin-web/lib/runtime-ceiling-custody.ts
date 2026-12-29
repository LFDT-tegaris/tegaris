import { z } from 'zod';
import { admitRuntimeCeilingSchema } from '../../../services/control-api/src/configuration/runtime-ceiling/contract';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
import { runtimeCeilingOriginalKey } from './platform-bootstrap-custody';

/** A pending write remains in this slot until the exact owner result is confirmed. */
export const ceilingOriginalKey = runtimeCeilingOriginalKey;
export const ceilingHistoryKey = 'openpc:runtime-ceiling-history:v1';
export const ceilingOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE']),
    requestKey: z.uuid(),
    reviewToken: z.string().min(80),
    candidate: admitRuntimeCeilingSchema,
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
    executionReviewToken: z.string().min(80).optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    operationId: z.uuidv7().optional(),
  })
  .superRefine((v, context) => {
    if (
      (v.phase === 'PREPARED' && (v.checkerId || v.approvalId)) ||
      (v.phase === 'REQUESTING' && !v.checkerId) ||
      (['APPROVAL', 'EXECUTING', 'COMPLETE'].includes(v.phase) &&
        (!v.checkerId || !v.approvalId)) ||
      (v.phase === 'EXECUTING' &&
        (!v.executionReviewToken || !v.executionAttemptId || !v.executionBusinessKey)) ||
      (v.phase === 'COMPLETE' && !v.operationId)
    )
      context.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type CeilingOriginal = z.infer<typeof ceilingOriginal>;
export function readCeilingOriginal() {
  const raw = localStorage.getItem(ceilingOriginalKey);
  return raw === null ? null : ceilingOriginal.parse(JSON.parse(raw));
}
export function saveCeilingOriginal(value: CeilingOriginal, actor: SimulationActor) {
  const original = ceilingOriginal.parse(value);
  if (!sameSimulationActor(original.actor, actor)) throw Error('Original belongs to another actor');
  const encoded = JSON.stringify(original);
  localStorage.setItem(ceilingOriginalKey, encoded);
  if (localStorage.getItem(ceilingOriginalKey) !== encoded)
    throw Error('Original was not retained');
}
