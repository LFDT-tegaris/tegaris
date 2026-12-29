import { z } from 'zod';
import { deploymentCustodyKey } from './deployment-custody';
const ref = z
    .string()
    .regex(
      /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    ),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  revision = z.string().regex(/^[1-9][0-9]{0,18}$/u);
export function isActivationGovernance(
  kind: string,
): kind is 'policy-activation-recovery' | 'policy-activation-renewal' {
  return kind === 'policy-activation-recovery' || kind === 'policy-activation-renewal';
}
export function activationGovernanceOriginalPresent() {
  try {
    const raw = localStorage.getItem(deploymentCustodyKey);
    if (raw === null) return false;
    const value = z
      .object({ kind: z.string().optional(), phase: z.string() })
      .safeParse(JSON.parse(raw));
    return !value.success || !value.data.kind || isActivationGovernance(value.data.kind);
  } catch {
    return true;
  }
}
export const activationCandidate = z
  .object({
    targetRef: ref,
    expectedRevision: revision,
    actionIntentId: z.string(),
    actionIntentDigest: digest,
    reason: z.string().min(1).max(1024),
    exactCohortDigest: digest,
    targets: z
      .array(z.object({ targetId: z.uuidv7() }).passthrough())
      .min(1)
      .max(256),
  })
  .passthrough()
  .refine((v) =>
    v.targets.every(
      (target, index) => index === 0 || v.targets[index - 1]!.targetId < target.targetId,
    ),
  );
export function activationSourceCurrent(kind: string, value: unknown) {
  const candidate = activationCandidate.safeParse(value);
  if (!candidate.success) return false;
  if (kind !== 'policy-activation-renewal') return true;
  if (candidate.data.command !== 'RENEW_POLICY_ACTIVATION') return false;
  return candidate.data.targets.every(
    (target) =>
      typeof target.providerObservationValidUntil === 'string' &&
      Number.isFinite(Date.parse(target.providerObservationValidUntil)) &&
      Date.parse(target.providerObservationValidUntil) > Date.now(),
  );
}
