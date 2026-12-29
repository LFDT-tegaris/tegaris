import { z } from 'zod';
import { simulationActor } from './event-simulation';

// This key is shared with reader admission and qualification to preserve cross-flow custody.
export const providerChangeOriginalKey = 'openpc:reader-admission-original:v1';
export const providerChangeDraftKey = 'openpc:provider-change-draft:v1';
export const providerChangeHistoryPrefix = 'openpc:provider-change-history:v1:';
export const providerChangeKind = z.enum(['provider-profile', 'provider-observation-renewal']);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const providerChangeOriginal = z
  .strictObject({
    actor: simulationActor,
    kind: providerChangeKind,
    phase: z.enum([
      'PREPARED',
      'REQUESTING',
      'APPROVAL',
      'EXECUTING',
      'RESUMING',
      'COMPLETE',
      'CLOSED',
    ]),
    requestKey: z.uuid(),
    reviewToken: z.string().min(80).max(1000000),
    candidateDigest: digest,
    candidate: z.record(z.string(), z.unknown()),
    targetId: z.uuidv7().optional(),
    sourceRevision: z.string().optional(),
    sourceFingerprint: digest.optional(),
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
    executionReviewToken: z.string().min(80).max(1000000).optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    operationId: z.uuidv7().optional(),
    resume: z
      .strictObject({
        actor: simulationActor,
        predecessorApprovalId: z.uuidv7(),
        predecessorAttemptId: z.uuid(),
        predecessorAttempt: z.string().regex(/^[1-9][0-9]*$/u),
        approvalRevision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
        reason: z.string().min(1).max(1024),
      })
      .optional(),
  })
  .superRefine((v, ctx) => {
    const renewal = v.kind === 'provider-observation-renewal';
    const source = !!v.targetId && !!v.sourceRevision && !!v.sourceFingerprint;
    const count = [v.executionReviewToken, v.executionAttemptId, v.executionBusinessKey].filter(
      Boolean,
    ).length;
    if (
      renewal !== source ||
      (count !== 0 && (count !== 3 || !['EXECUTING', 'RESUMING', 'COMPLETE'].includes(v.phase))) ||
      (v.phase === 'RESUMING') !== !!v.resume ||
      (v.phase === 'PREPARED' && (!!v.checkerId || !!v.approvalId)) ||
      (v.phase === 'REQUESTING' && (!v.checkerId || !!v.approvalId)) ||
      (['APPROVAL', 'EXECUTING', 'RESUMING', 'COMPLETE', 'CLOSED'].includes(v.phase) &&
        (!v.checkerId || !v.approvalId)) ||
      (v.phase === 'COMPLETE' && !v.operationId)
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent provider original' });
  });
export type ProviderChangeOriginal = z.infer<typeof providerChangeOriginal>;
export const providerChangeDraft = z.strictObject({
  actor: simulationActor,
  kind: providerChangeKind,
  targetId: z.uuidv7().optional(),
  chainId: z.string().max(20),
  endpointSecretRef: z.string().max(512),
  fingerprint: z.string().max(71),
  reason: z.string().max(1024),
  renewalValidUntil: z.string().max(32).optional(),
});
export type ProviderChangeDraft = z.infer<typeof providerChangeDraft>;
export function readProviderChangeOriginal() {
  const raw = localStorage.getItem(providerChangeOriginalKey);
  return raw === null ? null : providerChangeOriginal.parse(JSON.parse(raw));
}
export function readProviderChangeDraft() {
  const raw = localStorage.getItem(providerChangeDraftKey);
  return raw === null ? null : providerChangeDraft.parse(JSON.parse(raw));
}
