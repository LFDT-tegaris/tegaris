import { z } from 'zod';
import {
  configuredDurationMs,
  runtimeTestTtlPolicy,
} from '../../../../../../packages/security-kernel/src/test-ttl-policy';

const normalReviewMs = 1_800_000;
export const reviewLifetimeFields = {
  expiresAt: z.number().int().positive().optional(),
  durationPolicyDigest: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/u)
    .optional(),
};

/** Called only for server-created payloads protected by the BFF's existing AEAD. */
export function newReviewLifetime(issuedAt = Date.now()) {
  const policy = runtimeTestTtlPolicy();
  return {
    issuedAt,
    expiresAt: issuedAt + configuredDurationMs('reviewMs', normalReviewMs),
    ...(policy ? { durationPolicyDigest: policy.digest } : {}),
  };
}

export function reviewIsCurrent(
  review: { readonly issuedAt: number; readonly expiresAt?: number },
  now = Date.now(),
): boolean {
  const deadline = review.expiresAt ?? review.issuedAt + normalReviewMs;
  return (
    Number.isSafeInteger(deadline) &&
    review.issuedAt <= now &&
    deadline > review.issuedAt &&
    deadline - review.issuedAt <= 2_147_483_647 &&
    now < deadline
  );
}
