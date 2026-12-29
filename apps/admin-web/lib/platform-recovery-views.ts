/** Browser projections of the Identity owner's validated recovery responses.
 * The server route applies the complete owner schemas before returning these views. */
import { z } from 'zod';
const id = z.uuidv7();
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const instant = z.iso.datetime({ offset: true });
const revision = z.string().regex(/^[1-9][0-9]{0,19}$/u);
const boundedIntent = { recoveryId: id, enrollmentId: id, validFrom: instant, validUntil: instant };
const actorPair = z
  .object({ executorPrincipalId: id, custodianPrincipalIds: z.tuple([id, id]) })
  .passthrough();
const proof = z
  .object({
    principalId: id,
    phase: z.enum(['REQUEST', 'APPROVE', 'ACTIVATE']),
    proofId: id,
    verifiedAt: instant.optional(),
  })
  .passthrough();
const commonReceipt = {
  actors: actorPair,
  recoveryId: id,
  enrollmentId: id,
  intentDigest: digest,
  revision,
  state: z.enum(['DRAFT', 'REQUESTED', 'ACTIVE', 'COMPLETED', 'REVOKED', 'EXPIRED']),
  authority: z.string(),
  proofs: z.array(proof).max(4),
};
const sourceRoot = z.object({ rootEpoch: revision, rootDigest: digest }).passthrough();
const preparation = z.object({ replacementId: id }).passthrough();
const adminIntent = z
  .object({
    schema: z.literal('pc.identity.platform-recovery-intent'),
    ...boundedIntent,
    preparation,
  })
  .passthrough();
const rootPurpose = z.enum([
  'LOCAL_ROOT_EXPIRY_RECOVERY_ONLY',
  'LOCAL_ROOT_EXPIRY_PENDING_RECOVERY_ONLY',
  'LOCAL_ROOT_EXPIRY_PENDING_ANCESTRY_RECOVERY_ONLY',
]);
const rootIntent = z
  .object({
    schema: z.literal('pc.identity.local-root-expiry-recovery-intent'),
    ...boundedIntent,
    purpose: rootPurpose,
    predecessorEpoch: revision,
    predecessorRevision: revision,
    predecessorDigest: digest,
    successorScope: z.unknown(),
    pending: z.unknown().optional(),
    rootAncestry: z.unknown().optional(),
  })
  .passthrough();
const signerIntent = z
  .object({
    schema: z.literal('pc.identity.identity-envelope-recovery-intent'),
    ...boundedIntent,
    oldTrustDigest: digest,
    rotationId: id,
  })
  .passthrough();
export const platformRecoverySourceView = z
  .object({
    enrollmentId: id,
    authority: z.literal('NONE'),
    proposalBefore: instant,
    source: sourceRoot.extend({ executorPrincipalId: id }),
    preparation,
  })
  .passthrough();
export const platformRecoveryDraftView = z
  .object({
    intent: adminIntent,
    intentDigest: digest,
    state: z.literal('DRAFT'),
    authority: z.literal('NONE'),
  })
  .passthrough();
export const platformRecoveryReceiptView = z
  .object({ ...commonReceipt, intent: adminIntent })
  .passthrough()
  .refine((v) => v.intent.recoveryId === v.recoveryId && v.intent.enrollmentId === v.enrollmentId);
export const platformRecoveryChallengeView = z
  .object({
    challengeId: id,
    challenge: z.string().min(32).max(256),
    intentDigest: digest,
    phase: z.enum(['REQUEST', 'APPROVE', 'ACTIVATE']),
    rpId: z.string().min(1),
    credentialIds: z.array(z.string().min(1)).length(1),
    userVerification: z.literal('required'),
    expiresAt: instant,
  })
  .passthrough();
export const localRootExpiryRecoverySourceView = z
  .object({
    enrollmentId: id,
    purpose: rootPurpose,
    authority: z.literal('NONE'),
    actors: actorPair,
    source: sourceRoot.extend({
      rootRevision: revision,
      pending: z.unknown().optional(),
      rootAncestry: z.unknown().optional(),
    }),
    successorScope: z.unknown(),
    liveCase: z.object({ recoveryId: id, state: z.string() }).nullable(),
  })
  .passthrough();
export const localRootExpiryRecoveryDraftView = z
  .object({
    intent: rootIntent,
    intentDigest: digest,
    state: z.literal('DRAFT'),
    authority: z.literal('NONE'),
  })
  .passthrough();
export const localRootExpiryRecoveryReceiptView = z
  .object({
    ...commonReceipt,
    purpose: rootPurpose,
    intent: rootIntent,
    authority: z.literal('NONE'),
  })
  .passthrough()
  .refine(
    (v) =>
      v.intent.recoveryId === v.recoveryId &&
      v.intent.enrollmentId === v.enrollmentId &&
      v.intent.purpose === v.purpose,
  );
export const identityEnvelopeRecoverySourceView = z
  .object({
    enrollmentId: id,
    purpose: z.literal('IDENTITY_ENVELOPE_SIGNER_REPAIR_ONLY'),
    authority: z.literal('NONE'),
    source: sourceRoot.extend({ oldTrustDigest: digest, executorPrincipalId: id }),
    request: z.unknown(),
    issuerReplacement: z.unknown().optional(),
    liveCase: z.object({ recoveryId: id, state: z.string() }).nullable(),
  })
  .passthrough();
export const identityEnvelopeRecoveryDraftView = z
  .object({
    intent: signerIntent,
    intentDigest: digest,
    state: z.literal('DRAFT'),
    authority: z.literal('NONE'),
    issuerReplacement: z.unknown().optional(),
  })
  .passthrough();
export const identityEnvelopeRecoveryReceiptView = z
  .object({
    ...commonReceipt,
    intent: signerIntent,
    expired: z.boolean(),
    enrollmentState: z.enum(['ACTIVE', 'REVOKED']),
    receivingTrustState: z.enum(['ACTIVE', 'REVOKED']),
    lease: z
      .object({
        recoveryId: id,
        enrollmentId: id,
        rotationId: id,
        validFrom: instant,
        validUntil: instant,
      })
      .passthrough()
      .optional(),
    issuerReplacement: z.unknown().optional(),
  })
  .passthrough()
  .refine((v) => v.intent.recoveryId === v.recoveryId && v.intent.enrollmentId === v.enrollmentId);

export const identityEnvelopeRecoveryRotationCreationView = z
  .object({
    recoveryId: id,
    enrollmentId: id,
    rotationId: id,
    currentState: z.string(),
    currentRevision: revision,
    authority: z.string(),
  })
  .passthrough();
export const identityEnvelopeRecoveryRotationQueueView = z
  .object({
    recoveryId: id,
    rotationId: id,
    operationId: id,
    fromRevision: revision,
    fromState: z.string(),
    toState: z.string(),
    state: z.enum(['READY', 'STARTED', 'WRITE_AMBIGUITY', 'COMMITTED', 'FAILED']),
    authority: z.string(),
    permissionEffect: z.literal('NONE'),
    attempts: z
      .array(
        z
          .object({
            attemptId: id,
            method: z.string(),
            state: z.string(),
            ambiguityKind: z.string().nullable(),
          })
          .passthrough(),
      )
      .max(2),
    result: z.object({ revision: revision, state: z.string() }).passthrough().optional(),
  })
  .passthrough()
  .refine((v) => (v.state === 'COMMITTED') === (v.result !== undefined));
const discoveryCertificateBinding = z
  .object({
    targetId: id,
    predecessorCredentialId: id,
    predecessorRevision: revision,
    successorCredentialId: id,
    successorPublicKeySpkiDer: z.string().min(1).max(8192),
    successorPublicKeyDigest: digest,
  })
  .passthrough();
const discoveryIntent = z
  .object({
    schema: z.literal('pc.identity.discovery-certificate-recovery-intent'),
    ...boundedIntent,
    certificateRecovery: discoveryCertificateBinding,
    administrators: z.tuple([
      z.object({ principalId: id }).passthrough(),
      z.object({ principalId: id }).passthrough(),
    ]),
  })
  .passthrough();
export const discoveryCertificateRecoverySourceView = z
  .object({
    enrollmentId: id,
    authority: z.literal('NONE'),
    source: sourceRoot.extend({ executorPrincipalId: id }),
    certificateRecovery: discoveryCertificateBinding,
  })
  .passthrough();
export const discoveryCertificateRecoveryDraftView = z
  .object({
    intent: discoveryIntent,
    intentDigest: digest,
    state: z.literal('DRAFT'),
    authority: z.literal('NONE'),
  })
  .passthrough();
export const discoveryCertificateRecoveryReceiptView = z
  .object({
    ...commonReceipt,
    intent: discoveryIntent,
    completion: z
      .object({ operationId: id, predecessorCredentialId: id, successorCredentialId: id })
      .passthrough()
      .optional(),
  })
  .passthrough()
  .refine((v) => v.intent.recoveryId === v.recoveryId && v.intent.enrollmentId === v.enrollmentId);
