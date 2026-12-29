import { z } from 'zod';
import {
  eventDescriptorSchema,
  pinnedEventMetadataSchema,
} from '../../control-api/src/configuration/contract-abi/event-contracts.js';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const eventLifecycleRepresentation = 'EVENT_LIFECYCLE_V1' as const;
export const eventPolicyReadQuerySchema = z.strictObject({
  representation: z.literal(eventLifecycleRepresentation).optional(),
});
const lifecycleEvent = z.strictObject({
  policyId: z.uuidv7(),
  signature: z.string(),
  descriptor: eventDescriptorSchema.nullable(),
  filter: z.strictObject({
    indexedTopics: z.record(z.string(), z.array(z.string())),
    fromBlock: z.string().optional(),
    toBlock: z.string().optional(),
  }),
});
export const eventPolicyLifecycleReadSchema = z.strictObject({
  representation: z.literal(eventLifecycleRepresentation),
  policyVersionId: z.string(),
  policySetId: z.string(),
  semanticVersion: z.string(),
  kind: z.enum(['UPSERT', 'WITHDRAW']),
  sourcePolicyVersionId: z.string().nullable(),
  roleId: z.string(),
  roleName: z.string().nullable(),
  runtimeBindingId: z.string(),
  bindingRevision: z.string(),
  abiDigest: digest,
  metadata: pinnedEventMetadataSchema,
  events: z.array(lifecycleEvent).max(256),
  historicalEvents: z.strictObject({
    status: z.enum(['AVAILABLE', 'UNAVAILABLE', 'NOT_APPLICABLE']),
    events: z.array(lifecycleEvent).max(256),
  }),
});
export const eventPolicyReadSchema = z.strictObject({
  policyVersionId: z.string(),
  policySetId: z.string(),
  semanticVersion: z.string(),
  roleId: z.string(),
  roleName: z.string().nullable(),
  runtimeBindingId: z.string(),
  bindingRevision: z.string(),
  abiDigest: digest,
  contractName: z.string(),
  contractAddress: z.string(),
  chainId: z.string(),
  events: z
    .array(
      z.strictObject({
        policyId: z.uuidv7(),
        descriptor: eventDescriptorSchema,
        filter: z.strictObject({
          indexedTopics: z.record(z.string(), z.array(z.string())),
          fromBlock: z.string().optional(),
          toBlock: z.string().optional(),
        }),
      }),
    )
    .min(1)
    .max(256),
});
