import { z } from 'zod';
import { policySetCreateDraftSchema } from './workbench-shared/lib/policy-set-contract';
import { simulationActor } from './event-simulation';
export const policySetCreationKey = 'openpc:policy-set-creation:v1';
export const policySetCreationHistoryPrefix = 'openpc:policy-set-creation-history:v1:';
export const policySetCreation = z
  .strictObject({
    actor: simulationActor,
    name: z.string().max(160),
    reason: z.string().max(1024),
    phase: z.enum(['DRAFT', 'UNKNOWN', 'CONFIRMED']),
    request: policySetCreateDraftSchema.optional(),
    operationId: z.uuidv7().optional(),
    policySetId: z
      .string()
      .regex(
        /^urn:openpc:policy-set:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      )
      .optional(),
  })
  .superRefine((v, ctx) => {
    if (
      (v.phase === 'DRAFT' && (v.request || v.operationId || v.policySetId)) ||
      (v.phase !== 'DRAFT' &&
        (!v.request || v.request.name !== v.name || v.request.reason !== v.reason)) ||
      !!v.operationId !== !!v.policySetId ||
      (v.phase === 'CONFIRMED' && (!v.operationId || !v.policySetId))
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent policy-set creation' });
  });
export type PolicySetCreation = z.infer<typeof policySetCreation>;
export function readPolicySetCreation() {
  const raw = localStorage.getItem(policySetCreationKey);
  return raw === null ? null : policySetCreation.parse(JSON.parse(raw));
}
export function policySetCreationPresent() {
  try {
    return localStorage.getItem(policySetCreationKey) !== null;
  } catch {
    return true;
  }
}
