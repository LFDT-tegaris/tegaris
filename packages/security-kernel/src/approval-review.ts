import { z } from 'zod';
import { onboardingActions } from './onboarding-identifiers.js';

export const approvalReviewStates = {
  current: 'CURRENT',
  required: 'REVIEW_REQUIRED',
  superseded: 'SUPERSEDED',
  unavailable: 'UNAVAILABLE',
} as const;

export const foundationReviewRenewal = {
  schemaVersion: '1.0.0',
  cause: 'FOUNDATION_POLICY_CHANGED',
  reason:
    'Request fresh independent review of the unchanged assignment after Foundation governance changed.',
} as const;

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const positiveU64 = z
  .string()
  .regex(/^[1-9][0-9]{0,19}$/u)
  .refine((value) => BigInt(value) <= 18446744073709551615n);

/** Expected owner context, not caller-supplied authority or a compatibility claim. */
export const foundationReviewContextSchema = z.strictObject({
  schemaVersion: z.literal(foundationReviewRenewal.schemaVersion),
  cause: z.literal(foundationReviewRenewal.cause),
  foundationPolicyId: z.uuidv7(),
  foundationPolicyRevision: positiveU64,
  foundationPolicyDigest: digest,
});
export type FoundationReviewContext = z.infer<typeof foundationReviewContextSchema>;

/** Legacy RESUME bytes remain unchanged when foundationReview is absent. */
export const approvalResumeRequestSchema = z.strictObject({
  command: z.literal('RESUME'),
  actionIntentId: z.literal(onboardingActions.updateApproval),
  actionIntentDigest: digest,
  expectedRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  predecessorCandidateId: z.uuidv7(),
  expectedAttempt: z.string().regex(/^[1-9][0-9]*$/u),
  candidateDigest: digest,
  reason: z.string().min(1).max(1024),
  foundationReview: foundationReviewContextSchema.optional(),
});
export const approvalResumePurposeSchema = approvalResumeRequestSchema.extend({
  approvalRequestId: z
    .string()
    .regex(
      /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    ),
});
export type ApprovalResumeRequest = z.infer<typeof approvalResumeRequestSchema>;
export type ApprovalResumePurpose = z.infer<typeof approvalResumePurposeSchema>;

/** Review context is descriptive. It never grants execution or renewal authority. */
export const approvalReviewStatusSchema = z.strictObject({
  state: z.enum(['CURRENT', 'REVIEW_REQUIRED', 'SUPERSEDED', 'UNAVAILABLE']),
  foundation: foundationReviewContextSchema.nullable(),
  renewalPurpose: approvalResumePurposeSchema.nullable(),
});
export type ApprovalReviewStatus = z.infer<typeof approvalReviewStatusSchema>;

export const approvalCheckerRoutingSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('OPEN_INDEPENDENT'), checkerSubjectRef: z.null() }),
  z.strictObject({
    kind: z.literal('DESIGNATED'),
    checkerSubjectRef: z
      .string()
      .regex(
        /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
  }),
]);
