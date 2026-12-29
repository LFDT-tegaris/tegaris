import { z } from 'zod';
import { runtimeInvocationCapabilities } from '../../../../../packages/security-kernel/src/runtime-invocation-capabilities.js';
import { runtimeCeilingOperation } from '../../../../../packages/security-kernel/src/runtime-ceiling-operation.js';
export { runtimeCeilingOperation };

const uuid = z.uuidv7();
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const resource = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
export const runtimeCeilingAllocation = z.strictObject({
  id: uuid,
  revision: z.string().regex(/^[1-9][0-9]{0,19}$/u),
  binding: resource,
});
const sorted = (values: readonly string[]) =>
  values.every((value, index) => index === 0 || values[index - 1]! < value);
const capabilityIds = z.array(z.enum(runtimeInvocationCapabilities)).min(1).max(7).refine(sorted);
const riskClasses = z
  .array(z.enum(['BREAK_GLASS', 'HIGH', 'LOW', 'STANDARD']))
  .min(1)
  .max(4)
  .refine(sorted);
const grantCapabilities = z.array(z.enum(runtimeInvocationCapabilities)).max(7).refine(sorted);
const allocationAddition = z.strictObject({
  predecessorId: uuid,
  predecessorDigest: digest,
  allocations: z
    .array(runtimeCeilingAllocation)
    .min(1)
    .max(256)
    .refine((values) => sorted(values.map((value) => value.id))),
});
const scopedGrant = z.strictObject({
  resourceIds: z.array(resource).min(1).max(256).refine(sorted),
  capabilityIds: grantCapabilities,
  riskClasses,
});
export const admitRuntimeCeilingSchema = z.strictObject({
  resourceId: uuid,
  platformContextId: uuid,
  targetParticipantId: uuid,
  targetPrivacyDomainId: uuid,
  expectedPlatformEpoch: z
    .string()
    .regex(/^[1-9][0-9]{0,19}$/u)
    .refine((value) => BigInt(value) <= 18446744073709551615n),
  expectedPlatformDigest: digest,
  resourceIds: z.array(resource).min(1).max(256).refine(sorted),
  addition: z
    .union([
      allocationAddition.extend({ allocations: z.array(runtimeCeilingAllocation).length(0) }),
      allocationAddition,
      allocationAddition
        .extend({ kind: z.literal('SCOPED_GRANT'), capabilityIds: grantCapabilities, riskClasses })
        .refine((g) => g.capabilityIds.length > 0 || g.riskClasses.join() === 'LOW'),
    ])
    .optional(),
  factPublicationTargetResourceIds: z.array(resource).min(1).max(256).refine(sorted).optional(),
  capabilityIds,
  riskClasses,
  validUntil: z.iso.datetime({ precision: 3 }),
  expectedRevision: z.literal('0'),
  actionIntentId: z.literal(runtimeCeilingOperation.actionIntentId),
  actionIntentDigest: digest,
  reason: z.string().trim().min(10).max(1024),
});
export type AdmitRuntimeCeiling = z.infer<typeof admitRuntimeCeilingSchema>;
export const runtimeCeilingSourceSchema = z.strictObject({
  platformContextId: uuid,
  platformEpoch: z.string(),
  platformDigest: digest,
  validFromNs: z.string(),
  validUntilNs: z.string(),
  permissionEffect: z.literal('NONE'),
});

export const runtimeCeilingViewSchema = z.strictObject({
  resourceRef: resource,
  participantId: uuid,
  privacyDomainId: uuid,
  platformContextId: uuid,
  platformEpoch: z.string(),
  platformDigest: digest,
  targetParticipantId: uuid,
  targetPrivacyDomainId: uuid,
  resourceIds: z.array(resource),
  factPublicationTargetResourceIds: z.array(resource),
  capabilityIds: z.array(z.enum(runtimeInvocationCapabilities)),
  riskClasses: z.array(z.string()),
  validFrom: z.iso.datetime(),
  validUntil: z.iso.datetime(),
  admissionDigest: digest,
  predecessorId: uuid.optional(),
  grants: z.array(scopedGrant).min(1).max(256).optional(),
  state: z.literal('ADMITTED'),
  revision: z.literal('1'),
});
