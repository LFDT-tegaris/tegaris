'use client';
import { z } from 'zod';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
import { evidenceMakerKind } from './evidence-review';
import { evidenceExportSelectionView } from './evidence-export';
import { protectedDeliveryPresent } from './protected-delivery-custody';
import { isProtectedProofKind, protectedProofInput } from './protected-proof';
import { runtimeRetirementInput } from './runtime-retirement';
import { isDeletionPlanKind } from './evidence-deletion-plan';
import { factRetirementInput, factRetirementSummary, isFactRetirement } from './fact-retirement';
export function legacyEvidencePresent() {
  try {
    for (const storage of [localStorage, sessionStorage])
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        if (!key?.startsWith('openpc:transaction-workbench:v1:evidence')) continue;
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
export const evidenceOriginalKey = 'openpc:evidence-original:v2';
const original = z
  .strictObject({
    actor: simulationActor,
    kind: evidenceMakerKind,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING']),
    requestKey: z.uuid(),
    reviewToken: z
      .string()
      .min(80)
      .max(6 * 1024 * 1024),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    candidate: z.record(z.string(), z.unknown()),
    reason: z.string().min(1).max(1024),
    exportSelection: evidenceExportSelectionView.optional(),
    deletionReference: z.uuidv7().optional(),
    factRetirementInput: factRetirementInput.optional(),
    factRetirement: factRetirementSummary.optional(),
    runtimeRetirementInput: runtimeRetirementInput.optional(),
    protectedInput: protectedProofInput.optional(),
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
  })
  .superRefine((value, context) => {
    if (isDeletionPlanKind(value.kind) !== Boolean(value.deletionReference))
      context.addIssue({
        code: 'custom',
        message: 'Deletion review must retain its original reference',
      });
    if (isFactRetirement(value.kind) !== Boolean(value.factRetirementInput && value.factRetirement))
      context.addIssue({
        code: 'custom',
        message: 'Retirement review must retain its exact source',
      });
    if ((value.kind === 'evidence-deletion-runtime') !== Boolean(value.runtimeRetirementInput))
      context.addIssue({
        code: 'custom',
        message: 'Runtime retirement review must retain its inputs',
      });
    if (isProtectedProofKind(value.kind) !== Boolean(value.protectedInput))
      context.addIssue({
        code: 'custom',
        message: 'Protected proof review must retain its original selection',
      });
    if ((value.kind === 'evidence-export') !== Boolean(value.exportSelection))
      context.addIssue({
        code: 'custom',
        message: 'Export review must retain its exact selection',
      });
  });
export type EvidenceOriginal = z.infer<typeof original>;
export function evidenceOriginalPresent() {
  try {
    return (
      localStorage.getItem(evidenceOriginalKey) !== null ||
      legacyEvidencePresent() ||
      protectedDeliveryPresent()
    );
  } catch {
    return true;
  }
}
export function readEvidenceOriginal(actor: SimulationActor) {
  try {
    if (legacyEvidencePresent()) return { state: 'conflict' as const };
    const raw = localStorage.getItem(evidenceOriginalKey);
    if (raw === null) return { state: 'empty' as const };
    const value = original.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, value: value.data, raw };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveEvidenceOriginal(
  actor: SimulationActor,
  value: EvidenceOriginal,
  expected: string | null,
) {
  if (
    !original.safeParse(value).success ||
    !sameSimulationActor(value.actor, actor) ||
    legacyEvidencePresent() ||
    localStorage.getItem(evidenceOriginalKey) !== expected
  )
    throw Error('Original changed');
  const raw = JSON.stringify(value);
  localStorage.setItem(evidenceOriginalKey, raw);
  if (localStorage.getItem(evidenceOriginalKey) !== raw) throw Error('Original unavailable');
  return raw;
}
export function archiveEvidenceOriginal(id: string, raw: string) {
  if (localStorage.getItem(evidenceOriginalKey) !== raw) throw Error('Original changed');
  const history = `openpc:evidence-history:v2:${id}`,
    existing = localStorage.getItem(history);
  if (existing !== null && existing !== raw) throw Error('History differs');
  if (existing === null) localStorage.setItem(history, raw);
  if (localStorage.getItem(history) !== raw || localStorage.getItem(evidenceOriginalKey) !== raw)
    throw Error('History unavailable');
  localStorage.removeItem(evidenceOriginalKey);
}
