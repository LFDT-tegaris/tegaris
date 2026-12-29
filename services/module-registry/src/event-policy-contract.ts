import { z } from 'zod';
import { EVM_LOG_TOPIC_COUNT } from '../../../packages/security-kernel/src/evm-protocol.js';
import { eventTopicEncodings } from '../../../packages/security-kernel/src/event-visibility.js';
export { eventTopicEncodings } from '../../../packages/security-kernel/src/event-visibility.js';

const maximumBlockNumber = (1n << 64n) - 1n;
export const eventPolicyLimits = Object.freeze({
  rules: 256,
  alternatives: 64,
  inputBytes: 4096,
  blockDigits: maximumBlockNumber.toString().length,
});
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const revision = z.string().regex(/^[1-9][0-9]*$/u);
const resource = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
const blockPattern = /^(?:0|[1-9][0-9]{0,19})$/u;
export const eventCompositionPredecessorSchema = z.strictObject({
  generationId: z.uuidv7(),
  generationDigest: digest,
  policyVersionId: z.uuidv7(),
});

/** Only references are supplied; the owner resolves the unchanged identity. */
export const eventPolicyWithdrawalSchema = z.strictObject({
  sourcePolicyVersionId: z
    .string()
    .regex(
      /^urn:openpc:policy-version:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    ),
  predecessor: eventCompositionPredecessorSchema,
});
export type EventPolicyWithdrawal = z.infer<typeof eventPolicyWithdrawalSchema>;
/** Invalid text must be a validation result, never a BigInt parse exception. */
export const eventBlockNumberSchema = z
  .string()
  .max(eventPolicyLimits.blockDigits)
  .regex(blockPattern)
  .refine((value) => blockPattern.test(value) && BigInt(value) <= maximumBlockNumber);

/** References and typed choices only; owners materialize ABI, modules and digests. */
export const eventPolicyAuthoringSchema = z.strictObject({
  runtimeBindingId: resource,
  bindingRevision: revision,
  abiDigest: digest,
  roleId: z
    .string()
    .regex(
      /^urn:openpc:role:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    ),
  predecessor: eventCompositionPredecessorSchema.nullable(),
  events: z
    .array(
      z
        .strictObject({
          signature: z.string().min(1).max(256),
          predicates: z
            .array(
              z.strictObject({
                inputIndex: z.number().int().nonnegative().max(63),
                values: z
                  .array(
                    z.strictObject({
                      encoding: z.enum(eventTopicEncodings),
                      value: z.string().max(eventPolicyLimits.inputBytes),
                    }),
                  )
                  .min(1)
                  .max(eventPolicyLimits.alternatives),
              }),
            )
            .max(EVM_LOG_TOPIC_COUNT),
          fromBlock: eventBlockNumberSchema.optional(),
          toBlock: eventBlockNumberSchema.optional(),
        })
        .refine(
          (value) =>
            value.fromBlock === undefined ||
            value.toBlock === undefined ||
            !blockPattern.test(value.fromBlock) ||
            !blockPattern.test(value.toBlock) ||
            BigInt(value.fromBlock) <= BigInt(value.toBlock),
          'Block interval is reversed',
        ),
    )
    .min(1)
    .max(eventPolicyLimits.rules)
    .refine(
      (events) => new Set(events.map((event) => event.signature)).size === events.length,
      'Select each event once',
    ),
});
export type EventPolicyAuthoring = z.infer<typeof eventPolicyAuthoringSchema>;

export const eventPolicyVersionDraftSchema = z.strictObject({
  policySetId: z
    .string()
    .regex(
      /^urn:openpc:policy-set:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    ),
  semanticVersion: z.string().regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u),
  reason: z.string().min(1).max(1024),
  eventAuthoring: eventPolicyAuthoringSchema,
});

export type EventPolicyVersionDraft = z.infer<typeof eventPolicyVersionDraftSchema>;

/** UI submission contracts share the public owner's exclusive version shapes. */
export const eventPolicyWithdrawalVersionDraftSchema = eventPolicyVersionDraftSchema
  .omit({ eventAuthoring: true })
  .extend({ eventWithdrawal: eventPolicyWithdrawalSchema })
  .strict();
export const eventPolicyVersionSubmissionSchema = z.union([
  eventPolicyVersionDraftSchema,
  eventPolicyWithdrawalVersionDraftSchema,
]);
export type EventPolicyVersionSubmission = z.infer<typeof eventPolicyVersionSubmissionSchema>;
