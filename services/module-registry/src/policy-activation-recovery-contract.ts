import { z } from 'zod';
import { policyActivationRecoveryOperation } from '@openpc/security-kernel';

const id = z.uuidv7();
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const revision = z
  .string()
  .refine((value) => /^[1-9][0-9]{0,18}$/u.test(value) && BigInt(value) <= 9223372036854775807n);

/** Owner-derived custody for an unchanged, unstarted forward activation.
 * This is review input, never an execution capability. */
export const activationRecoverySourceSchema = z.strictObject({
  schemaVersion: z.literal('1.0'),
  occurrenceId: id,
  targetRef: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u),
  expectedRevision: revision,
  releaseBundleId: id,
  policyGenerationDigest: digest,
  exactCohortDigest: digest,
  foundationPolicyId: id,
  foundationRevision: revision,
  foundationDigest: digest,
  targets: z
    .array(
      z.strictObject({
        targetId: id,
        targetRevision: revision,
        predecessorDigest: digest.nullable(),
        workId: id,
        originalOperationId: id,
        configurationDigest: digest,
        generationId: id,
        generationDigest: digest,
        originalInputId: id.nullable(),
        currentInputId: id,
        failureEventId: id,
        failureDigest: digest,
        previousAttemptCount: z.number().int().nonnegative(),
        withdrawalRevision: revision.nullable(),
        withdrawalDigest: digest.nullable(),
      }),
    )
    .min(1)
    .max(256)
    .refine(
      (targets) =>
        targets.every(
          (target, index) => index === 0 || targets[index - 1]!.targetId < target.targetId,
        ),
      'Recovery targets must be unique and ordered',
    ),
});

export type ActivationRecoverySource = z.infer<typeof activationRecoverySourceSchema>;

/** The complete reviewed intent is persisted before submission. Its digest is
 * also the execution purpose; no later read can silently replace these pins. */
export const recoverPolicyActivationSchema = activationRecoverySourceSchema.extend({
  actionIntentId: z.literal(policyActivationRecoveryOperation.actionIntentId),
  actionIntentDigest: digest,
  reason: z.string().min(1).max(1024),
});
export type RecoverPolicyActivation = z.infer<typeof recoverPolicyActivationSchema>;
