import { z } from 'zod';
import { configurationMutationOperation } from '../../../packages/security-kernel/src/configuration-operations';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { providerQualificationDraftPresent } from './provider-qualification';

export const readerAdmissionKey = 'openpc:reader-admission-original:v1';
export const readerAdmissionDecisionKey = 'openpc:reader-admission-decision:v1';
export const readerAdmissionDraftKey = 'openpc:reader-admission-draft:v1';
export const readerAdmissionHistoryPrefix = 'openpc:reader-admission-history:v1:';
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const reference = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
const body = z.strictObject({
  actionIntentId: z.literal('ACT-INDEXER_APPROVE_PROFILE-V1'),
  actionIntentDigest: digest,
  reason: z.string().min(1).max(1024),
  targetRef: reference,
  expectedRevision: z.string().regex(/^(0|[1-9][0-9]{0,19})$/u),
  inputDigest: digest,
});
export const readerAdmissionOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED']),
    requestKey: z.uuid(),
    custodyOrigin: z.literal('OWNER_APPROVAL').optional(),
    reviewToken: z.string().min(80).max(1000000),
    candidateDigest: digest,
    candidate: body,
    checkerId: z.uuidv7().optional(),
    approvalId: z.uuidv7().optional(),
    executionReviewToken: z.string().min(80).max(1000000).optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    closure: z
      .object({ approvalState: z.string(), candidateState: z.string(), revision: z.string() })
      .optional(),
    completion: z
      .object({
        operationId: z.uuidv7(),
        state: z.string(),
        truthState: z.string(),
        readerState: z.string(),
        readerRevision: z.string(),
      })
      .optional(),
  })
  .superRefine((value, context) => {
    const hasApproval = !!value.approvalId && !!value.checkerId;
    const validPhase =
      value.phase === 'PREPARED'
        ? !value.checkerId && !value.approvalId
        : value.phase === 'REQUESTING'
          ? !!value.checkerId && !value.approvalId
          : hasApproval;
    const validClosure =
      value.phase === 'CLOSED'
        ? !!value.closure &&
          ['REJECTED', 'EXPIRED', 'CANCELLED'].includes(value.closure.approvalState) &&
          ['EXPIRED', 'CANCELLED'].includes(value.closure.candidateState)
        : !value.closure;
    const validCompletion =
      value.phase === 'COMPLETE'
        ? !!value.completion &&
          ((value.completion.state === 'SUCCEEDED' && value.completion.truthState === 'SUCCESS') ||
            (value.completion.state === 'FAILED' && value.completion.truthState === 'FAILED'))
        : !value.completion;
    const refreshCount = [
      value.executionReviewToken,
      value.executionAttemptId,
      value.executionBusinessKey,
    ].filter(Boolean).length;
    const validRefresh =
      refreshCount === 0 || (refreshCount === 3 && ['EXECUTING', 'COMPLETE'].includes(value.phase));
    if (!validPhase || !validClosure || !validCompletion || !validRefresh)
      context.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type ReaderAdmissionOriginal = z.infer<typeof readerAdmissionOriginal>;
export const readerAdmissionDecision = z.strictObject({
  actor: simulationActor,
  phase: z.literal('APPROVING'),
  approvalId: z.uuidv7(),
  candidateDigest: digest,
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
  makerSubjectRef: reference,
});
export type ReaderAdmissionDecision = z.infer<typeof readerAdmissionDecision>;
export const readerAdmissionDraft = z.strictObject({
  actor: simulationActor,
  sourceId: z.uuidv7(),
  reason: z.string().max(1024),
});
export function readReaderAdmissionDraft() {
  const raw = localStorage.getItem(readerAdmissionDraftKey);
  return raw === null ? null : readerAdmissionDraft.parse(JSON.parse(raw));
}
export const readerAdmissionSnapshot = deploymentSnapshot.extend({
  kind: z.literal('indexer-admission'),
  candidate: deploymentSnapshot.shape.candidate.extend({
    attemptId: z.uuid().optional(),
    businessIdempotencyKey: z.string().min(16).max(128).nullable().optional(),
  }),
  reviewToken: z.string().min(80).max(1000000).optional(),
});
export type ReaderAdmissionSnapshot = z.infer<typeof readerAdmissionSnapshot>;
export const readerAdmissionPreview = z.object({
  reviewToken: z.string().min(80).max(1000000),
  preview: z.object({
    kind: z.literal('indexer-admission'),
    candidateDigest: digest,
    candidate: body,
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
  }),
});
export function readReaderAdmission(): ReaderAdmissionOriginal | null {
  const raw = localStorage.getItem(readerAdmissionKey);
  return raw === null ? null : readerAdmissionOriginal.parse(JSON.parse(raw));
}
export function readerAdmissionPresent() {
  try {
    return (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDecisionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem('openpc:fact-admission-original:v1') !== null ||
      localStorage.getItem('openpc:governed-maker-verification:v1') !== null ||
      localStorage.getItem('openpc:governed-decision-verification:v1') !== null ||
      localStorage.getItem('openpc:module-upgrade-verification:v1') !== null ||
      localStorage.getItem('openpc:wallet-binding-draft:v1') !== null ||
      localStorage.getItem('openpc:module-lifecycle-draft:v1') !== null ||
      providerQualificationDraftPresent()
    );
  } catch {
    return true;
  }
}
export function legacyReaderAdmissionPresent() {
  try {
    for (const storage of [localStorage, sessionStorage])
      for (let index = 0; index < storage.length; index++) {
        const key = storage.key(index);
        if (!key?.startsWith('openpc:transaction-workbench:v1:runtime')) continue;
        const raw = storage.getItem(key);
        if (raw === null) continue;
        const parsed = z
          .object({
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
export async function readerAdmissionActionDigest() {
  const operation = configurationMutationOperation('CFG-OP-ADMIT-INDEXER-PROFILE');
  const bytes = new TextEncoder().encode(
    [
      operation.actionIntentId,
      operation.resourceType,
      operation.operationClass,
      'HIGH',
      'true',
      'true',
      'true',
      'AUTHORIZED_ONLY',
      'REDACTED',
      'APPROVE_INDEXER_PROFILE',
    ].join('\0'),
  );
  const hashed = await crypto.subtle.digest('SHA-256', bytes);
  return (
    'sha256:' +
    Array.from(new Uint8Array(hashed), (byte) => byte.toString(16).padStart(2, '0')).join('')
  );
}
export async function readReaderAdmissionSnapshot(
  actor: SimulationActor,
  approvalId: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId })}`,
    { cache: 'no-store', signal },
  );
  const value = readerAdmissionSnapshot.parse(response.ok ? await response.json() : undefined);
  const exact = `urn:openpc:resource:${approvalId}`,
    candidate = body.parse(value.candidate.candidate);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== exact ||
    value.candidate.approvalRequestId !== exact ||
    value.approval.actionIntentId !== candidate.actionIntentId ||
    value.candidate.actionIntentId !== candidate.actionIntentId ||
    candidate.actionIntentDigest !== (await readerAdmissionActionDigest()) ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    value.candidate.candidateDigest !== (await digestJson(candidate)) ||
    value.candidate.resourceRef !== candidate.targetRef ||
    value.candidate.expectedRevision !== candidate.expectedRevision ||
    value.candidate.redactedFields.length !== 0 ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Owner request changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
