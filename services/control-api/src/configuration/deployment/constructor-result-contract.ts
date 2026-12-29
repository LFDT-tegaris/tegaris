import { z } from 'zod';

const digest = z.string().regex(/^[0-9a-f]{64}$/u);
const hashBytes = z.array(z.number().int().min(0).max(255)).length(32);
const uint64 = z
  .string()
  .regex(/^(0|[1-9][0-9]{0,19})$/u)
  .refine((value) => BigInt(value) <= 18446744073709551615n);
const limits = z.strictObject({
  maxDepth: z.number().int().min(1).max(16),
  maxFrames: z.number().int().min(1).max(64),
  maxResponseBytes: z
    .number()
    .int()
    .min(100000)
    .max(4 * 1024 * 1024),
  timeoutMs: z.number().int().min(500).max(30000),
});
const inspectionFields = {
  selectionDigest: digest,
  profileDigest: digest,
  settingsDigest: digest,
  bindingDigest: digest,
  interactionPathDigest: digest,
  rootExecutionComplete: z.literal(true),
  rootFrameCount: z.literal(1),
  forbiddenInteractionAttempts: z.literal(0),
  opcodeSteps: z.number().int().min(1).max(25000),
  callTraceDigest: digest,
  opcodeTraceDigest: digest,
  runtimeCodeHash: hashBytes,
};
const factoryMechanism = z.enum(['Create', 'Create2']);
export const constructorCiglInspectionSchema = z.discriminatedUnion('schemaVersion', [
  z.strictObject({
    ...inspectionFields,
    schemaVersion: z.literal('PC-CONSTRUCTOR-CIGL-INSPECTION-1'),
    rootCreationAttempts: z.literal(1),
    childCreationAttempts: z.literal(0),
  }),
  z.strictObject({
    ...inspectionFields,
    schemaVersion: z.literal('PC-CONSTRUCTOR-CIGL-INSPECTION-2'),
    factoryMechanism,
    rootCreationAttempts: z.literal(0),
    childCreationAttempts: z.literal(1),
  }),
]);
const expectationFields = {
  publicationDigest: digest,
  publicationSourceDigest: digest,
  settingsDigest: digest,
  settingsSourceDigest: digest,
  profileDigest: digest,
  limits,
  preflight: constructorCiglInspectionSchema,
  preflightWitnessDigest: digest,
  anchorDigest: digest,
  requestDigest: digest,
  transactionHash: hashBytes,
};
const expectation = z
  .discriminatedUnion('schemaVersion', [
    z.strictObject({
      ...expectationFields,
      schemaVersion: z.literal('PC-CONSTRUCTOR-CIGL-EXPECTATION-1'),
    }),
    z.strictObject({
      ...expectationFields,
      schemaVersion: z.literal('PC-CONSTRUCTOR-CIGL-EXPECTATION-2'),
      factoryMechanism,
    }),
  ])
  .superRefine((value, context) => {
    const factory = value.schemaVersion === 'PC-CONSTRUCTOR-CIGL-EXPECTATION-2';
    if (
      factory
        ? value.preflight.schemaVersion !== 'PC-CONSTRUCTOR-CIGL-INSPECTION-2' ||
          value.preflight.factoryMechanism !== value.factoryMechanism ||
          value.limits.maxDepth < 2 ||
          value.limits.maxFrames < 2
        : value.preflight.schemaVersion !== 'PC-CONSTRUCTOR-CIGL-INSPECTION-1'
    )
      context.addIssue({
        code: 'custom',
        message: 'Constructor evidence version/mechanism inconsistent.',
      });
  });
const comparison = z.strictObject({
  schemaVersion: z.literal('PC-CONSTRUCTOR-CIGL-COMPARISON-1'),
  expectationDigest: digest,
  transactionHash: hashBytes,
  blockHash: digest,
  blockNumber: uint64,
  expectedPathDigest: digest,
  mined: constructorCiglInspectionSchema,
});

/** A filtered DTO only after the Rust owner verifies the native V2 signature,
 * original preparation and comparison. This schema cannot issue authority. */
export const constructorCiglResultSchema = z
  .strictObject({
    schemaVersion: z.literal('PC-CONSTRUCTOR-CIGL-RESULT-1'),
    expectation,
    comparison: comparison.nullable(),
    outcome: z.enum(['PREFLIGHT_ONLY', 'MATCHED', 'DIVERGED']),
  })
  .superRefine((result, context) => {
    const comparison = result.comparison;
    const outcome =
      comparison === null
        ? 'PREFLIGHT_ONLY'
        : comparison.expectedPathDigest === comparison.mined.interactionPathDigest
          ? 'MATCHED'
          : 'DIVERGED';
    if (result.outcome !== outcome)
      context.addIssue({ code: 'custom', message: 'Constructor comparison outcome inconsistent.' });
    if (
      comparison &&
      (comparison.mined.schemaVersion !== result.expectation.preflight.schemaVersion ||
        ('factoryMechanism' in comparison.mined ? comparison.mined.factoryMechanism : undefined) !==
          ('factoryMechanism' in result.expectation
            ? result.expectation.factoryMechanism
            : undefined) ||
        comparison.mined.bindingDigest !== result.expectation.preflight.bindingDigest ||
        comparison.mined.selectionDigest !== result.expectation.preflight.selectionDigest ||
        comparison.mined.profileDigest !== result.expectation.profileDigest ||
        comparison.mined.settingsDigest !== result.expectation.settingsDigest ||
        comparison.expectedPathDigest !== result.expectation.preflight.interactionPathDigest ||
        comparison.transactionHash.some(
          (byte, index) => byte !== result.expectation.transactionHash[index],
        ))
    )
      context.addIssue({ code: 'custom', message: 'Constructor comparison binding inconsistent.' });
  });
