import { z } from 'zod';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
import { authoredRuntimeEnvelopeScope } from './workbench-shared/app/api/v1/ui/runtime-envelope-authoring';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { runtimeInvocationCapabilities } from '../../../packages/security-kernel/src/runtime-invocation-capabilities';

export const envelopeStepUpSchema = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: z.string(),
  resourceId: z.string(),
  resourceDigest: z.string(),
});
export const participantEnvelopeRecordSchema = z.object({
  id: z.uuid(),
  state: z.string(),
  semanticDigest: z.string(),
  resourceIds: z.array(z.string()),
  privacyDomainIds: z.array(z.string()),
  actionIntentIds: z.array(z.string()).optional(),
  capabilityIds: z.array(z.string()).optional(),
  riskClasses: z.array(z.string()).optional(),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  validFrom: z.string(),
  validUntil: z.string().nullable(),
});
export const participantEnvelopeSnapshotSchema = z.object({
  actor: z.object({
    sessionId: z.string(),
    principalId: z.string(),
    participantId: z.string(),
    privacyDomainId: z.string(),
    contextEpoch: z.string(),
    contextMode: z.literal('PARTICIPANT'),
  }),
  requiresStepUp: envelopeStepUpSchema.optional(),
  envelopes: z.array(z.object({ effect: participantEnvelopeRecordSchema })),
  envelopeNextCursor: z.string().nullable().optional(),
  approvals: z.array(
    z.object({
      approvalRequestId: z.string(),
      candidateDigest: z.string(),
      state: z.string(),
      revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
      makerSubjectRef: z.string(),
      checkerSubjectRef: z.string().nullable(),
      stepUp: envelopeStepUpSchema.optional(),
    }),
  ),
  approvalNextCursor: z.string().nullable().optional(),
});
export const participantEnvelopeApprovalSnapshotSchema = participantEnvelopeSnapshotSchema.omit({
  envelopes: true,
  envelopeNextCursor: true,
});
export const participantEnvelopeReviewSchema = z.object({
  reviewToken: z.string(),
  approvalRequestId: z.string().optional(),
  review: z.object({
    reviewExpiresAt: z.number().int().positive(),
    kind: z.enum(['CREATE_ENVELOPE', 'SUBMIT_ENVELOPE', 'ACTIVATE_ENVELOPE']),
    resourceId: z.string(),
    targetParticipantId: z.string(),
    targetPrivacyDomainId: z.string(),
    checkerPrincipalId: z.uuid().optional(),
    candidateDigest: z.string(),
    reason: z.string(),
    scopeKind: z.enum(['RUNTIME', 'FACT_PRODUCER']).optional(),
    administrationActionIntentIds: z.array(z.string()).optional(),
    scopedResourceIds: z.array(z.string()).optional(),
    capabilityIds: z.array(z.string()).optional(),
    riskClasses: z.array(z.string()).optional(),
    makerCheckerRequired: z.boolean().optional(),
    stepUpRequired: z.boolean().optional(),
    validFrom: z.string().optional(),
    validUntil: z.string().optional(),
    stepUp: envelopeStepUpSchema,
  }),
});
export const participantEnvelopeDetailSchema = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  resourceRef: z.string(),
  candidate: z.record(z.string(), z.unknown()),
  envelope: participantEnvelopeRecordSchema.optional(),
});
export type ParticipantEnvelopeSnapshot = z.infer<typeof participantEnvelopeSnapshotSchema>;
export type ParticipantEnvelopeReview = z.infer<typeof participantEnvelopeReviewSchema>;

export const participantEnvelopeReviewKey = 'openpc:participant-envelope-review:v2';
export const participantEnvelopeAttemptKey = 'openpc:participant-envelope-attempt:v2';
const savedReview = z.strictObject({
  actor: simulationActor,
  value: participantEnvelopeReviewSchema,
});
const originalAttempt = z.strictObject({
  actor: simulationActor,
  command: z.enum([
    'PREVIEW_ENVELOPE',
    'PREVIEW_SUBMIT',
    'PREVIEW_ACTIVATE',
    'SUBMIT',
    'APPROVE',
    'COMMIT',
  ]),
  resourceId: z.uuid(),
  candidateDigest: z
    .string()
    .regex(/^sha256:[a-f0-9]{64}$/u)
    .optional(),
  approvalRequestId: z.uuid().optional(),
  expectedRevision: z
    .string()
    .regex(/^(?:0|[1-9][0-9]*)$/u)
    .optional(),
  makerSubjectRef: z.string().optional(),
  intent: z.record(z.string(), z.unknown()).optional(),
});
export type ParticipantEnvelopeAttempt = z.infer<typeof originalAttempt>;

/** Never overwrite a saved review or an uncertain write from another context. */
export function readParticipantEnvelopeState(actor: SimulationActor) {
  try {
    const reviewRaw = localStorage.getItem(participantEnvelopeReviewKey);
    const attemptRaw = localStorage.getItem(participantEnvelopeAttemptKey);
    const review = reviewRaw !== null ? savedReview.parse(JSON.parse(reviewRaw)) : null;
    const attempt = attemptRaw !== null ? originalAttempt.parse(JSON.parse(attemptRaw)) : null;
    if (
      (review && !sameSimulationActor(actor, review.actor)) ||
      (attempt && !sameSimulationActor(actor, attempt.actor))
    )
      return { kind: 'conflict' as const };
    if (
      review &&
      (review.value.review.targetParticipantId !== actor.participantId ||
        review.value.review.targetPrivacyDomainId !== actor.privacyDomainId)
    )
      return { kind: 'conflict' as const };
    return { kind: 'available' as const, review: review?.value ?? null, attempt };
  } catch {
    return { kind: 'conflict' as const };
  }
}

export function saveParticipantEnvelopeAttempt(value: ParticipantEnvelopeAttempt) {
  const attempt = originalAttempt.parse(value);
  if (localStorage.getItem(participantEnvelopeAttemptKey) !== null)
    throw Error('Original attempt exists');
  const encoded = JSON.stringify(attempt);
  localStorage.setItem(participantEnvelopeAttemptKey, encoded);
  if (localStorage.getItem(participantEnvelopeAttemptKey) !== encoded)
    throw Error('Original attempt unavailable');
}

export function clearParticipantEnvelopeAttempt(value: ParticipantEnvelopeAttempt) {
  const encoded = JSON.stringify(originalAttempt.parse(value));
  if (localStorage.getItem(participantEnvelopeAttemptKey) !== encoded)
    throw Error('Original attempt changed');
  localStorage.removeItem(participantEnvelopeAttemptKey);
}

export function saveParticipantEnvelopeReview(
  actor: SimulationActor,
  value: ParticipantEnvelopeReview,
  previous: ParticipantEnvelopeReview | null,
) {
  const state = readParticipantEnvelopeState(actor);
  if (state.kind !== 'available' || JSON.stringify(state.review) !== JSON.stringify(previous))
    throw Error('Saved review changed');
  const encoded = JSON.stringify(savedReview.parse({ actor, value }));
  localStorage.setItem(participantEnvelopeReviewKey, encoded);
  if (localStorage.getItem(participantEnvelopeReviewKey) !== encoded)
    throw Error('Review custody unavailable');
}

export function archiveParticipantEnvelopeReview(
  actor: SimulationActor,
  value: ParticipantEnvelopeReview,
  outcome: string,
  original?: ParticipantEnvelopeAttempt,
) {
  const state = readParticipantEnvelopeState(actor);
  if (
    state.kind !== 'available' ||
    JSON.stringify(state.attempt) !== JSON.stringify(original ?? null) ||
    JSON.stringify(state.review) !== JSON.stringify(value)
  )
    throw Error('Saved review changed');
  const key = `openpc:participant-envelope-history:v2:${value.review.candidateDigest}:${value.review.kind}:${value.approvalRequestId ?? 'unsubmitted'}`;
  const encoded = JSON.stringify({ actor, value, outcome });
  const prior = localStorage.getItem(key);
  if (prior !== null && prior !== encoded) throw Error('Review history conflicts');
  localStorage.setItem(key, encoded);
  if (localStorage.getItem(key) !== encoded) throw Error('Review history unavailable');
  localStorage.removeItem(participantEnvelopeReviewKey);
  if (original) clearParticipantEnvelopeAttempt(original);
}

async function digest(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')}`;
}

/** Verify the actual Participant-root candidate and action before any authenticator prompt. */
export async function validateParticipantEnvelopeReview(
  actor: SimulationActor,
  value: ParticipantEnvelopeReview,
) {
  const review = participantEnvelopeReviewSchema.parse(value).review;
  if (
    review.targetParticipantId !== actor.participantId ||
    review.targetPrivacyDomainId !== actor.privacyDomainId ||
    review.reviewExpiresAt <= Date.now() ||
    review.stepUp.resourceId !== review.resourceId
  )
    throw Error('Review context or validity changed');
  const action =
    review.kind === 'CREATE_ENVELOPE'
      ? {
          id: onboardingActions.updateParticipant,
          digest: onboardingActionDigests.updateParticipant,
        }
      : review.kind === 'SUBMIT_ENVELOPE'
        ? { id: onboardingActions.createApproval, digest: onboardingActionDigests.createApproval }
        : {
            id: onboardingActions.activateParticipant,
            digest: 'sha256:a3de751c7a68380154458c737a54b0d7de5328e33f83b8e37bd5ef610b2304c4',
          };
  if (
    review.stepUp.actionIntentId !== action.id ||
    review.stepUp.actionIntentDigest !== action.digest
  )
    throw Error('Review action changed');
  if (review.kind === 'CREATE_ENVELOPE') {
    const capabilities = z.array(z.enum(runtimeInvocationCapabilities)).parse(review.capabilityIds);
    const risks = z
      .array(z.enum(['LOW', 'STANDARD', 'HIGH', 'BREAK_GLASS']))
      .parse(review.riskClasses);
    if (
      !review.scopeKind ||
      !review.scopedResourceIds ||
      !review.validFrom ||
      !review.validUntil ||
      review.makerCheckerRequired === undefined ||
      review.stepUpRequired === undefined ||
      Date.parse(review.validUntil) <= Date.now() + 5 * 60_000
    )
      throw Error('Review scope or validity changed');
    const scope = authoredRuntimeEnvelopeScope(
      {
        scopeKind: review.scopeKind,
        capabilityIds: capabilities,
        resourceIds: review.scopedResourceIds,
        targetProfileIds: [],
        riskClasses: risks,
        targetParticipantId: actor.participantId,
        targetPrivacyDomainId: actor.privacyDomainId,
        makerCheckerRequired: review.makerCheckerRequired,
        stepUpRequired: review.stepUpRequired,
      },
      (BigInt(Date.parse(review.validFrom)) * 1_000_000n).toString(),
      (BigInt(Date.parse(review.validUntil)) * 1_000_000n).toString(),
    );
    if (
      !scope ||
      (await digest({
        schema: 'pc.identity.authority-envelope-proposal',
        schemaVersion: 1,
        envelopeId: review.resourceId,
        issuance: 'PARTICIPANT_ROOT',
        usable: scope,
        grantable: scope,
        id: review.resourceId,
        participantId: actor.participantId,
        state: 'DRAFT',
      })) !== review.candidateDigest
    )
      throw Error('Participant envelope candidate differs');
  } else if (review.kind === 'ACTIVATE_ENVELOPE') {
    if ((await digest({ envelopeId: review.resourceId })) !== review.candidateDigest)
      throw Error('Activation candidate differs');
  } else {
    const body = {
      actionIntentId: onboardingActions.createApproval,
      actionIntentDigest: onboardingActionDigests.createApproval,
      candidateDigest: review.candidateDigest,
      makerSubjectRef: `urn:openpc:resource:${actor.principalId}`,
      checkerSubjectRef: review.checkerPrincipalId
        ? `urn:openpc:resource:${review.checkerPrincipalId}`
        : null,
      reason: review.reason,
    };
    if ((await digest(body)) !== review.stepUp.resourceDigest)
      throw Error('Approval request step-up binding differs');
  }
  if (review.kind !== 'SUBMIT_ENVELOPE' && review.stepUp.resourceDigest !== review.candidateDigest)
    throw Error('Review step-up binding differs');
}
