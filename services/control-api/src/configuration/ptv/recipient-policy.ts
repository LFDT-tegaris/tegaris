import {
  ptvSubjectSchema,
  maximumPtvAdditionalViewers,
} from '../../../../../packages/security-kernel/src/ptv-audience.js';
import { z } from 'zod';
const unique = (values: readonly string[]) => new Set(values).size === values.length;
/** Explicit governed eligibility and blocklist coverage for this write method.
 * Exact selected set material must be independently admitted; missing is denial. */
export const ptvRecipientPolicySchema = z.strictObject({
  version: z.union([z.literal(1), z.literal(2)]),
  requiredRoles: z
    .array(
      z
        .string()
        .regex(
          /^urn:openpc:role:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
        ),
    )
    .min(1)
    .max(64)
    .refine(unique),
  blockedSubjects: z
    .array(ptvSubjectSchema)
    .max(4096)
    .refine((values) => unique(values.map((value) => JSON.stringify(value)))),
  maximumAdditionalRecipients: z.number().int().min(0).max(maximumPtvAdditionalViewers),
  namedSet: z
    .strictObject({
      ownerParticipantId: z.uuidv7(),
      setId: z.uuidv7(),
      version: z
        .string()
        .regex(/^[1-9][0-9]{0,19}$/u)
        .refine((value) => BigInt(value) <= 18_446_744_073_709_551_615n),
      digest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    })
    .nullable(),
});
export type PtvRecipientPolicy = z.infer<typeof ptvRecipientPolicySchema>;
