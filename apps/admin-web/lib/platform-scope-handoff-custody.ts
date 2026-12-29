import { z } from 'zod';
import { actorSchema, reviewSchema } from './platform-scope-handoff-review';
import { platformScopeHandoffKey } from './platform-bootstrap-custody';

export const scopeHandoffOriginal = z.strictObject({
  actor: actorSchema,
  review: reviewSchema,
  phase: z.enum(['REVIEWED', 'SUBMITTING', 'REQUESTED', 'RESUMING', 'EXECUTING', 'COMPLETE']),
  approvalId: z.uuidv7().optional(),
  resumeReview: reviewSchema.optional(),
  resourceReservationId: z.uuidv7().optional(),
  result: z
    .object({
      replacementId: z.uuidv7(),
      successorDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
      state: z.enum(['WITHDRAWING', 'COMMITTED']),
      revision: z.string(),
      operationId: z.uuidv7(),
    })
    .optional(),
});
export type ScopeHandoffOriginal = z.infer<typeof scopeHandoffOriginal>;
export function readScopeHandoffOriginal() {
  const raw = localStorage.getItem(platformScopeHandoffKey);
  return raw === null ? null : scopeHandoffOriginal.parse(JSON.parse(raw));
}
export function saveScopeHandoffOriginal(
  value: ScopeHandoffOriginal,
  previous: ScopeHandoffOriginal | null,
) {
  const existing = readScopeHandoffOriginal();
  if (JSON.stringify(existing) !== JSON.stringify(previous)) throw Error('Original changed');
  const raw = JSON.stringify(scopeHandoffOriginal.parse(value));
  localStorage.setItem(platformScopeHandoffKey, raw);
  if (localStorage.getItem(platformScopeHandoffKey) !== raw) throw Error('Original not retained');
}
