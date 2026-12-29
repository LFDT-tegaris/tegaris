import { z } from 'zod';
import { simulationActor } from './event-simulation';
import { walletCandidate } from './wallet-binding-review';

export const walletMakerDraftKey = 'openpc:wallet-binding-draft:v1';
// The BFF refuses to reuse a prior wallet approval whose reason cannot be checked.
export const walletBindingApprovalAvailable = true;
// A single governed-workflow slot also prevents conflicting new-UI makers.
export const walletMakerOriginalKey = 'openpc:reader-admission-original:v1';
export const walletMakerHistoryPrefix = 'openpc:wallet-binding-history:v1:';
export const walletMakerDraft = z.strictObject({
  actor: simulationActor,
  walletBindingId: z.uuidv7(),
  subjectId: z.string().max(36),
  subjectLabel: z.string().max(256),
  chainId: z.string().max(20),
  walletAddress: z.string().max(42),
  reason: z.string().max(1024),
});
export type WalletMakerDraft = z.infer<typeof walletMakerDraft>;
export const walletMakerOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED']),
    requestKey: z.uuid(),
    reviewToken: z.string().min(80).max(1000000),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    candidate: walletCandidate,
    reason: z.string().min(1).max(1024),
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
    executionReviewToken: z.string().min(80).max(1000000).optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    operationId: z.uuidv7().optional(),
  })
  .superRefine((value, ctx) => {
    const count = [
      value.executionReviewToken,
      value.executionAttemptId,
      value.executionBusinessKey,
    ].filter(Boolean).length;
    if (
      (value.phase === 'PREPARED' && (value.checkerId || value.approvalId)) ||
      (value.phase === 'REQUESTING' && (!value.checkerId || value.approvalId)) ||
      (['APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED'].includes(value.phase) &&
        (!value.checkerId || !value.approvalId)) ||
      (count !== 0 && (count !== 3 || !['EXECUTING', 'COMPLETE'].includes(value.phase))) ||
      (value.phase === 'COMPLETE' && !value.operationId)
    )
      ctx.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type WalletMakerOriginal = z.infer<typeof walletMakerOriginal>;
export function readWalletMakerOriginal() {
  const raw = localStorage.getItem(walletMakerOriginalKey);
  return raw === null ? null : walletMakerOriginal.parse(JSON.parse(raw));
}
export function readWalletMakerDraft() {
  const raw = localStorage.getItem(walletMakerDraftKey);
  return raw === null ? null : walletMakerDraft.parse(JSON.parse(raw));
}
