import { z } from 'zod';
import {
  createProviderProfileSchema,
  providerProfileResponseSchema,
  providerQualificationSchema,
  updateProviderProfileSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { providerReviewAction } from './provider-review';
import type { ProviderReviewKind } from './provider-review';
import { verifySessionActor } from './verify-session-actor';

const schema = deploymentSnapshot.extend({
  kind: z.literal('provider-qualification'),
  candidate: deploymentSnapshot.shape.candidate.extend({
    attemptId: z.uuid().optional(),
    businessIdempotencyKey: z.string().min(16).max(128).nullable().optional(),
  }),
  reviewToken: z.string().min(80).max(1000000).optional(),
});
export type ProviderQualificationSnapshot = z.infer<typeof schema>;
const providerSnapshotSchema = deploymentSnapshot.extend({
  kind: z.enum(['provider-profile', 'provider-qualification', 'provider-observation-renewal']),
});
export type ProviderDecisionSnapshot = z.infer<typeof providerSnapshotSchema>;
export async function validateProviderDecisionSnapshot(
  actor: SimulationActor,
  id: string,
  raw: unknown,
  signal: AbortSignal,
) {
  const value = providerSnapshotSchema.parse(raw),
    action = await providerReviewAction(value.kind),
    exact = `urn:openpc:resource:${id}`,
    body = (
      value.kind === 'provider-profile'
        ? createProviderProfileSchema
        : value.kind === 'provider-qualification'
          ? providerQualificationSchema
          : updateProviderProfileSchema
    ).parse(value.candidate.candidate);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== exact ||
    value.candidate.approvalRequestId !== exact ||
    value.approval.actionIntentId !== action.id ||
    value.candidate.actionIntentId !== action.id ||
    body.actionIntentId !== action.id ||
    body.actionIntentDigest !== action.digest ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    value.candidate.candidateDigest !== (await digestJson(body)) ||
    value.candidate.redactedFields.length !== 0 ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Provider request changed');
  if (value.kind === 'provider-profile') {
    const profile = createProviderProfileSchema.parse(body);
    if (
      profile.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      value.candidate.expectedRevision !== '0'
    )
      throw Error('Provider registration changed');
  } else if (value.kind === 'provider-qualification') {
    const qualification = providerQualificationSchema.parse(body);
    if (
      qualification.targetRef !== value.candidate.resourceRef ||
      qualification.expectedRevision !== value.candidate.expectedRevision
    )
      throw Error('Provider qualification changed');
  } else if (
    updateProviderProfileSchema.parse(body).expectedRevision !== value.candidate.expectedRevision
  )
    throw Error('Provider renewal changed');
  if (value.result) {
    const result = providerProfileResponseSchema.parse(value.result);
    if (
      result.providerProfileId !== value.candidate.resourceRef ||
      result.participantId !== `urn:openpc:participant:${actor.participantId}`
    )
      throw Error('Provider result changed');
  }
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
export async function readProviderDecisionSnapshot(
  actor: SimulationActor,
  id: string,
  kind: ProviderReviewKind,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = await validateProviderDecisionSnapshot(
    actor,
    id,
    response.ok ? await response.json() : undefined,
    signal,
  );
  if (value.kind !== kind) throw Error('Provider request kind changed');
  return value;
}
export async function readProviderQualificationSnapshot(
  actor: SimulationActor,
  id: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  return validateProviderQualificationSnapshot(
    actor,
    id,
    response.ok ? await response.json() : undefined,
    signal,
  );
}
export async function validateProviderQualificationSnapshot(
  actor: SimulationActor,
  id: string,
  raw: unknown,
  signal: AbortSignal,
) {
  const value = schema.parse(raw),
    body = providerQualificationSchema.parse(value.candidate.candidate),
    action = await providerReviewAction('provider-qualification'),
    exact = `urn:openpc:resource:${id}`;
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== exact ||
    value.candidate.approvalRequestId !== exact ||
    value.approval.actionIntentId !== action.id ||
    value.candidate.actionIntentId !== action.id ||
    body.actionIntentId !== action.id ||
    body.actionIntentDigest !== action.digest ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    value.candidate.candidateDigest !== (await digestJson(body)) ||
    value.candidate.resourceRef !== body.targetRef ||
    value.candidate.expectedRevision !== body.expectedRevision ||
    value.candidate.redactedFields.length !== 0 ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Owner request changed');
  if (value.result) {
    const result = providerProfileResponseSchema.parse(value.result);
    if (
      result.providerProfileId !== body.targetRef ||
      result.participantId !== `urn:openpc:participant:${actor.participantId}`
    )
      throw Error('Owner result changed');
  }
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
export function legacyProviderTransactionPresent() {
  try {
    for (const storage of [localStorage, sessionStorage])
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        if (!key?.startsWith('openpc:transaction-workbench:v1:providers')) continue;
        const raw = storage.getItem(key);
        if (raw === null) continue;
        const value = z
          .object({
            value: z
              .object({ reviewToken: z.string().optional(), approvalId: z.string().optional() })
              .passthrough(),
          })
          .safeParse(JSON.parse(raw));
        if (!value.success || value.data.value.reviewToken || value.data.value.approvalId)
          return true;
      }
    return false;
  } catch {
    return true;
  }
}

// The original key and legacy completion field names are shared with reader admission so a
// single durable request remains protected across both flows and earlier deployed versions.
export const providerQualificationOriginalKey = 'openpc:reader-admission-original:v1';
export const providerQualificationDraftKey = 'openpc:provider-qualification-draft:v1';
export const providerQualificationHistoryPrefix = 'openpc:provider-qualification-history:v1:';
const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const candidateSchema = providerQualificationSchema.extend({
  actionIntentId: z.literal('ACT-PROVIDER_APPROVE_QUALIFICATION-V1'),
});
export const providerQualificationOriginal = z
  .strictObject({
    actor: actorSchema,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE', 'CLOSED']),
    requestKey: z.uuid(),
    reviewToken: z.string().min(80).max(1000000),
    candidateDigest: digest,
    candidate: candidateSchema,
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
  .superRefine((v, ctx) => {
    const approval = !!v.approvalId && !!v.checkerId;
    const validPhase =
      v.phase === 'PREPARED'
        ? !v.checkerId && !v.approvalId
        : v.phase === 'REQUESTING'
          ? !!v.checkerId && !v.approvalId
          : approval;
    const validClosure =
      v.phase === 'CLOSED'
        ? !!v.closure &&
          ['REJECTED', 'EXPIRED', 'CANCELLED'].includes(v.closure.approvalState) &&
          ['EXPIRED', 'CANCELLED'].includes(v.closure.candidateState)
        : !v.closure;
    const validCompletion =
      v.phase === 'COMPLETE'
        ? !!v.completion &&
          ((v.completion.state === 'SUCCEEDED' && v.completion.truthState === 'SUCCESS') ||
            (v.completion.state === 'FAILED' && v.completion.truthState === 'FAILED'))
        : !v.completion;
    const count = [v.executionReviewToken, v.executionAttemptId, v.executionBusinessKey].filter(
      Boolean,
    ).length;
    const validRefresh =
      count === 0 || (count === 3 && ['EXECUTING', 'COMPLETE'].includes(v.phase));
    if (!validPhase || !validClosure || !validCompletion || !validRefresh)
      ctx.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type ProviderQualificationOriginal = z.infer<typeof providerQualificationOriginal>;
const draftSchema = z.strictObject({
  actor: actorSchema,
  sourceId: z.uuidv7(),
  reason: z.string().max(1024),
});
export function readProviderQualificationOriginal() {
  const raw = localStorage.getItem(providerQualificationOriginalKey);
  return raw === null ? null : providerQualificationOriginal.parse(JSON.parse(raw));
}
export function readProviderQualificationDraft() {
  const raw = localStorage.getItem(providerQualificationDraftKey);
  return raw === null ? null : draftSchema.parse(JSON.parse(raw));
}
export function providerQualificationDraftPresent() {
  try {
    return (
      localStorage.getItem(providerQualificationDraftKey) !== null ||
      localStorage.getItem('openpc:provider-change-draft:v1') !== null ||
      localStorage.getItem('openpc:module-lifecycle-draft:v1') !== null ||
      localStorage.getItem('openpc:module-registration-draft:v1') !== null ||
      localStorage.getItem('openpc:module-upgrade-draft:v1') !== null
    );
  } catch {
    return true;
  }
}
export const providerQualificationPreview = z.object({
  reviewToken: z.string().min(80).max(1000000),
  preview: z.object({
    kind: z.literal('provider-qualification'),
    candidateDigest: digest,
    candidate: candidateSchema,
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
  }),
});
