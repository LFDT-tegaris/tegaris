import { z } from 'zod';

// These limits validate form input. The service checks the submitted policy.
export const policySetNameMaximumCharacters = 160;
export const policySetReasonMaximumCharacters = 1024;
export const policySetSchema = z
  .object({
    policySetId: z
      .string()
      .regex(
        /^urn:openpc:policy-set:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
    participantId: z.string(),
    name: z.string().min(1).max(policySetNameMaximumCharacters),
    state: z.enum(['DRAFT', 'ACTIVE', 'RETIRED']),
    activeVersionDigest: z
      .string()
      .regex(/^sha256:[0-9a-f]{64}$/u)
      .nullable(),
    revision: z.string().regex(/^[1-9][0-9]*$/u),
  })
  .passthrough();

export const policySetCreateDraftSchema = z.strictObject({
  requestKey: z.uuid(),
  name: policySetSchema.shape.name.refine((name) => name.trim().length > 0),
  reason: z.string().min(1).max(policySetReasonMaximumCharacters),
});
