import { z } from 'zod';
import { runtimeInvocationCapabilities } from '../../../packages/security-kernel/src/runtime-invocation-capabilities';
const hash = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const platformMakerActor = z.object({
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string(),
  role: z.enum(['operator', 'viewer']),
});
export const platformMakerStep = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: hash,
  resourceId: z.uuid(),
  resourceDigest: hash,
});
export const platformMakerReview = z.object({
  reviewToken: z.string().min(80).max(65536),
  approvalRequestId: z.uuid().optional(),
  review: z.object({
    kind: z.literal('CREATE_ENVELOPE'),
    targetParticipantId: z.uuid(),
    targetPrivacyDomainId: z.uuid(),
    checkerPrincipalId: z.uuid(),
    resourceId: z.uuidv7(),
    candidateDigest: hash,
    expectedRevision: z.literal('0'),
    reason: z.string().min(10).max(1024),
    validFrom: z.iso.datetime(),
    validUntil: z.iso.datetime(),
    scopeKind: z.enum(['RUNTIME', 'FACT_PRODUCER']).optional(),
    platformScopeReplacementId: z.uuidv7().optional(),
    scopedResourceIds: z.array(z.string()).min(1).max(16),
    riskClasses: z.array(z.string()).min(1).max(4),
    capabilityIds: z.array(z.enum(runtimeInvocationCapabilities)).max(7),
    makerCheckerRequired: z.boolean(),
    stepUpRequired: z.boolean(),
    administrationActionIntentIds: z.array(z.string()),
    administrationResourceIds: z.array(z.string()),
    stepUp: platformMakerStep,
  }),
});
export const platformSavedMaker = z.object({
  actor: platformMakerActor,
  ownerPrivacyDomainId: z.uuid(),
  value: platformMakerReview,
  handoff: z.object({ preparationApprovalId: z.uuidv7(), principalId: z.uuidv7() }).optional(),
});
export const platformMakerOriginal = z
  .object({
    actor: platformMakerActor,
    ownerPrivacyDomainId: z.uuid(),
    phase: z.enum(['PREVIEW', 'SUBMIT', 'COMMIT']),
    envelopeId: z.uuidv7(),
    targetParticipantId: z.uuid(),
    candidateDigest: hash.optional(),
    approvalRequestId: z.uuid().optional(),
  })
  .superRefine((v, ctx) => {
    if (
      (v.phase === 'PREVIEW' && (v.candidateDigest || v.approvalRequestId)) ||
      (v.phase === 'SUBMIT' && (!v.candidateDigest || v.approvalRequestId)) ||
      (v.phase === 'COMMIT' && (!v.candidateDigest || !v.approvalRequestId))
    )
      ctx.addIssue({ code: 'custom', message: 'Invalid original' });
  });
export type PlatformMakerActor = z.infer<typeof platformMakerActor>;
export type PlatformSavedMaker = z.infer<typeof platformSavedMaker>;
export type PlatformMakerOriginal = z.infer<typeof platformMakerOriginal>;
export const platformMakerReviewKey = 'openpc:platform-envelope-maker-review:v1';
export const platformMakerOriginalKey = 'openpc:platform-envelope-maker-original:v1';
export const platformMakerHistoryKey = 'openpc:platform-envelope-maker-history:v1';
export const platformMakerLegacyKey = 'openpc:rpc-platform-envelope:v1';
export function samePlatformMakerActor(a: PlatformMakerActor, b: PlatformMakerActor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    (a.privacyDomainId ?? null) === (b.privacyDomainId ?? null) &&
    a.contextEpoch === b.contextEpoch &&
    a.role === b.role
  );
}
