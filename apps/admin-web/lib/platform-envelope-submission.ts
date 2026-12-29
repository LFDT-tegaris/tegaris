import { z } from 'zod';
import { platformMakerActor, platformMakerStep } from './platform-envelope-maker';

const digest = z.string().regex(/^sha256:[a-f0-9]{64}$/u);
export const submissionReview = z.object({
  reviewToken: z.string().min(80).max(65536),
  approvalRequestId: z.uuid().optional(),
  review: z.object({
    kind: z.literal('SUBMIT_ENVELOPE'),
    resourceId: z.uuid(),
    targetParticipantId: z.uuid(),
    targetPrivacyDomainId: z.uuid(),
    checkerPrincipalId: z.uuid(),
    candidateDigest: digest,
    expectedRevision: z.literal('1'),
    reason: z.string().min(10).max(1024),
    stepUp: platformMakerStep,
  }),
});
export const savedSubmission = z.object({
  actor: platformMakerActor,
  ownerPrivacyDomainId: z.uuid(),
  reservationId: z.uuidv7().optional(),
  after: z.uuid().optional(),
  value: submissionReview,
});
export const originalSubmission = z
  .object({
    actor: platformMakerActor,
    ownerPrivacyDomainId: z.uuid(),
    reservationId: z.uuidv7().optional(),
    approvalId: z.uuid().optional(),
    targetParticipantId: z.uuid(),
    envelopeId: z.uuid(),
    candidateDigest: digest,
    phase: z.enum(['ASSERTING', 'DISPATCHING']),
  })
  .refine((value) => !value.approvalId || value.phase === 'DISPATCHING');
export type SavedSubmission = z.infer<typeof savedSubmission>;
export type OriginalSubmission = z.infer<typeof originalSubmission>;
export const submissionReviewKey = 'openpc:platform-envelope-submission-review:v1';
export const submissionOriginalKey = 'openpc:platform-envelope-submission-original:v1';
export const submissionHistoryKey = 'openpc:platform-envelope-submission-history:v1';
