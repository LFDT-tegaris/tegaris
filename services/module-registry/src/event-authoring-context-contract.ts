import { z } from 'zod';
import { collectionResponseSchema } from '../../control-api/src/configuration/resource-contracts.js';

export const eventAuthoringBaseSchema = z.strictObject({
  generationId: z.uuidv7(),
  generationDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  policyVersionId: z.uuidv7(),
  policySetId: z.string(),
  name: z.string(),
  semanticVersion: z.string(),
});
export const eventAuthoringBasePageSchema = collectionResponseSchema(eventAuthoringBaseSchema);

/** Input grammar shared by the owner route and public query projection. */
export const eventAuthoringBaseQuerySchema = z.strictObject({
  cursor: z.string().min(1).max(2048).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(25),
});
