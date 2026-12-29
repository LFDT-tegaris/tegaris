import { z } from 'zod';
import {
  createAbiArtifactSchema,
  createLogicalContractSchema,
  createRuntimeBindingSchema,
} from '../contract-assets.js';
import { actionEnvelopeSchema, uuidSchema } from '../resource-contracts.js';
import { allocationSelectionSchema } from './selection.js';

// Root context IDs include admitted legacy UUIDs. New resource IDs remain v7.
const platformContextId = z.uuid();
export const importPlatformAbiSchema = createAbiArtifactSchema.safeExtend({ platformContextId });
export const createPlatformContractSchema = createLogicalContractSchema.extend({
  platformContextId,
});
export const createPlatformVersionSchema = createRuntimeBindingSchema
  .safeExtend({
    platformContextId,
    // Optional, approval-bound provenance for reusing an existing configured
    // binding. Kept in the immutable candidate; the persisted binding stays canonical.
    sourceVersionId: z.uuidv7().optional(),
    expectedSourceVersionRevision: z
      .string()
      .regex(/^[1-9][0-9]{0,18}$/u)
      .optional(),
  })
  .superRefine((value, context) => {
    if (
      (value.sourceVersionId === undefined) !==
      (value.expectedSourceVersionRevision === undefined)
    )
      context.addIssue({
        code: 'custom',
        message: 'Select the source version and its current revision together',
        path: ['sourceVersionId'],
      });
  });
export const createPlatformAllocationSchema = actionEnvelopeSchema
  .extend({
    platformContextId,
    resourceId: uuidSchema.optional(),
    selection: allocationSelectionSchema,
    expectedVersionRevision: z
      .string()
      .regex(/^[1-9][0-9]{0,18}$/u)
      .optional(),
    // Explicit, independently reviewed adoption preserves existing policies and
    // effects. The server verifies the complete immutable binding identity.
    adoptExistingBindingId: uuidSchema.optional(),
  })
  .strict();

// The approved command changes availability only; immutable source bytes,
// binding identity and existing allocation decisions retain their owners.
export const changePlatformVersionAvailabilitySchema = actionEnvelopeSchema
  .extend({
    platformContextId,
    resourceId: uuidSchema.optional(),
    versionId: uuidSchema,
    expectedVersionRevision: z.string().regex(/^[1-9][0-9]{0,18}$/u),
    state: z.enum(['ACTIVE', 'QUARANTINED', 'RETIRED']),
  })
  .strict();

const allocationChangeBase = actionEnvelopeSchema.extend({
  platformContextId,
  resourceId: uuidSchema.optional(),
  allocationId: uuidSchema,
  expectedAllocationRevision: z.string().regex(/^[1-9][0-9]{0,18}$/u),
});
// The ordinary immutable candidate/approval/evidence history owns the change
// command. A revocation preserves its last selection for accurate history.
export const changePlatformAllocationSchema = z.discriminatedUnion('state', [
  allocationChangeBase.extend({ state: z.literal('REVOKED') }).strict(),
  allocationChangeBase
    .extend({
      state: z.literal('ACTIVE'),
      methods: allocationSelectionSchema.shape.methods,
      events: allocationSelectionSchema.shape.events,
    })
    .strict(),
]);
