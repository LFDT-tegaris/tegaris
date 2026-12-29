import { allocationAvailabilitySchema } from './method-contracts.js';
import { allocatedSourceVersionSchema } from '../platform-contract-catalogue/source-metadata-contract.js';
import { z } from 'zod';
import { EVM_LOG_TOPIC_COUNT, MAX_ABI_ITEMS } from './limits.js';
import { digestSchema, openPcUrnSchema } from '../resource-contracts.js';
import { eventTopicEncodings } from '../../../../../packages/security-kernel/src/event-visibility.js';

export const unsupportedEventReasons = Object.freeze({
  anonymous: 'ANONYMOUS_EVENT_UNSUPPORTED',
  inputCount: 'EVENT_INPUT_COUNT_EXCEEDED',
  signatureLength: 'EVENT_SIGNATURE_LENGTH_EXCEEDED',
} as const);

export const eventMetadataAvailability = Object.freeze({
  current: 'CURRENT',
  available: 'AVAILABLE',
  unavailable: 'UNAVAILABLE',
} as const);
export const pinnedEventMetadataSchema = z.strictObject({
  bindingStatus: z.enum([eventMetadataAvailability.current, eventMetadataAvailability.unavailable]),
  abiStatus: z.enum([eventMetadataAvailability.available, eventMetadataAvailability.unavailable]),
  currentBindingRevision: z.string().nullable(),
  currentBindingState: z.string().nullable(),
  contractName: z.string().nullable(),
  contractAddress: z.string().nullable(),
  chainId: z.string().nullable(),
});

export const eventDescriptorSchema = z.strictObject({
  signature: z.string(),
  anonymous: z.boolean(),
  unsupportedReason: z.enum(unsupportedEventReasons).nullable(),
  topic0: z
    .string()
    .regex(/^0x[0-9a-f]{64}$/u)
    .nullable(),
  inputs: z.array(
    z.strictObject({
      name: z.string(),
      type: z.string(),
      inputIndex: z.number().int().nonnegative(),
      indexed: z.boolean(),
      topicIndex: z
        .number()
        .int()
        .min(0)
        .max(EVM_LOG_TOPIC_COUNT - 1)
        .nullable(),
      hashed: z.boolean(),
      encodings: z.array(z.enum(eventTopicEncodings)).max(eventTopicEncodings.length),
    }),
  ),
});
export type EventDescriptor = z.infer<typeof eventDescriptorSchema>;

export const bindingEventCatalogueSchema = z.strictObject({
  sourceVersion: allocatedSourceVersionSchema.nullable().optional(),
  availability: allocationAvailabilitySchema.optional(),
  runtimeBindingId: openPcUrnSchema,
  bindingRevision: z.string().regex(/^[1-9][0-9]*$/u),
  abiDigest: digestSchema,
  events: z.array(eventDescriptorSchema).max(MAX_ABI_ITEMS),
});
