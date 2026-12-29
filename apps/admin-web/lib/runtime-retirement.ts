import { z } from 'zod';
const reference = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
export const runtimeRetirementInput = z.object({
  retentionPolicyId: reference,
  previousDeletionJobId: reference.nullable(),
});
