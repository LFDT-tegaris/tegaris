import { z } from 'zod';
import { eventTopicEncodings } from '../../../packages/security-kernel/src/event-visibility.js';
import { eventBlockNumberSchema, eventPolicyLimits } from './event-policy-contract.js';
import { EVM_LOG_TOPIC_COUNT } from '../../../packages/security-kernel/src/evm-protocol.js';

export const visibilitySimulationRequestSchema = z
  .strictObject({
    visibilityPolicyId: z.uuidv7(),
    purpose: z.string().min(1).max(256),
    dimensions: z
      .array(z.enum(['EXISTENCE', 'METADATA', 'PAYLOAD', 'EVIDENCE', 'EXPORT']))
      .min(1)
      .max(5),
    fields: z.array(z.string().min(1).max(256)).max(64),
    humanIdentitySubjectId: z.uuidv7().optional(),
    assignmentId: z.uuidv7().optional(),
    eventSample: z
      .union([
        z.strictObject({
          blockNumber: eventBlockNumberSchema,
          topics: z
            .array(z.string().regex(/^0x[0-9a-f]{64}$/u))
            .min(1)
            .max(EVM_LOG_TOPIC_COUNT),
        }),
        z.strictObject({
          blockNumber: eventBlockNumberSchema,
          values: z
            .array(
              z.strictObject({
                inputIndex: z.number().int().nonnegative().max(63),
                encoding: z.enum(eventTopicEncodings),
                value: z.string().max(eventPolicyLimits.inputBytes),
              }),
            )
            .max(EVM_LOG_TOPIC_COUNT),
        }),
      ])
      .optional(),
  })
  .refine((value) => {
    const provided = [value.humanIdentitySubjectId, value.assignmentId, value.eventSample].filter(
      (field) => field !== undefined,
    ).length;
    return provided === 0 || provided === 3;
  }, 'Event simulation requires the exact reader, assignment and sample together');
