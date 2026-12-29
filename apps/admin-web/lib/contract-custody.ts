import { z } from 'zod';
import { simulationActor } from './event-simulation';

export const contractCustodyKey = 'openpc:contract-registration-original:v1';
export const contractHistoryKey = 'openpc:contract-registration-history:v1';
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const contractOriginal = z
  .strictObject({
    actor: simulationActor,
    kind: z.enum(['contract-asset', 'contract-binding', 'contract-abi', 'contract-method']),
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'RESUMING', 'EXECUTING', 'COMPLETE']),
    requestKey: z.uuid(),
    reservationId: z.uuidv7().optional(),
    reviewToken: z
      .string()
      .min(80)
      .max(6 * 1024 * 1024),
    executionReviewToken: z
      .string()
      .min(80)
      .max(6 * 1024 * 1024)
      .optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    candidateDigest: digest,
    candidate: z.record(z.string(), z.unknown()),
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
    resume: z
      .strictObject({
        actor: simulationActor.optional(),
        predecessorApprovalId: z.uuidv7(),
        predecessorAttemptId: z.uuid(),
        predecessorAttempt: z.string().regex(/^[1-9][0-9]*$/u),
        approvalRevision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
        reason: z.string().min(1).max(1024),
      })
      .optional(),
  })
  .superRefine((value, context) => {
    const count = [
      value.executionReviewToken,
      value.executionAttemptId,
      value.executionBusinessKey,
    ].filter(Boolean).length;
    if (count !== 0 && !(count === 3 && ['EXECUTING', 'COMPLETE'].includes(value.phase)))
      context.addIssue({ code: 'custom', message: 'Inconsistent execution review' });
  });
export type ContractOriginal = z.infer<typeof contractOriginal>;
export const contractCheckerOriginal = z.strictObject({
  actor: simulationActor,
  phase: z.literal('APPROVING'),
  approvalId: z.uuidv7(),
  candidateDigest: digest,
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
  makerSubjectRef: z.string(),
});
export type ContractCheckerOriginal = z.infer<typeof contractCheckerOriginal>;
export const anyContractOriginal = z.union([contractOriginal, contractCheckerOriginal]);
export function readContractOriginal() {
  const raw = localStorage.getItem(contractCustodyKey);
  return raw !== null ? anyContractOriginal.parse(JSON.parse(raw)) : null;
}
export function contractOriginalPresent() {
  try {
    return localStorage.getItem(contractCustodyKey) !== null;
  } catch {
    return true;
  }
}

const legacySaved = z.object({
  actor: simulationActor,
  value: z
    .object({
      kind: z.string().optional(),
      reviewToken: z.string().optional(),
      approvalId: z.string().optional(),
    })
    .strict(),
});
const draft = z
  .object({
    values: z.record(z.string(), z.string()),
    reason: z.string(),
    checkerId: z.string(),
    originalRequestKey: z.string(),
    reservedApprovalId: z.string(),
  })
  .strict();
const legacyDraft = z.object({
  actor: simulationActor,
  value: z.object({ draft: draft.optional(), returns: z.record(z.string(), draft) }).strict(),
});
function dirty(value: z.infer<typeof draft>) {
  return (
    Object.values(value.values).some(Boolean) ||
    !!value.reason ||
    !!value.checkerId ||
    !!value.originalRequestKey ||
    !!value.reservedApprovalId
  );
}
/** Inspect without invoking the older Workbench's actor-change cleanup. */
export function legacyContractPresent() {
  try {
    for (const storage of [localStorage, sessionStorage]) {
      for (let index = 0; index < storage.length; index++) {
        const key = storage.key(index);
        if (!key) continue;
        const value = storage.getItem(key);
        if (value === null) continue;
        if (
          key.startsWith('openpc:transaction-workbench:v1:modules') ||
          key.startsWith('openpc:transaction-workbench:v1:contracts')
        ) {
          const parsed = legacySaved.safeParse(JSON.parse(value));
          if (!parsed.success) return true;
          const saved = parsed.data.value;
          if (
            (saved.reviewToken || saved.approvalId) &&
            (!saved.kind || saved.kind.startsWith('contract-'))
          )
            return true;
        }
        if (key === 'openpc:contract-binding-draft:v1') {
          const parsed = legacyDraft.safeParse(JSON.parse(value));
          if (!parsed.success) return true;
          if (
            (parsed.data.value.draft && dirty(parsed.data.value.draft)) ||
            Object.keys(parsed.data.value.returns).length > 0
          )
            return true;
        }
      }
    }
    return false;
  } catch {
    return true;
  }
}
