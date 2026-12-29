import { z } from 'zod';
export const runtimePublicationSchema = z.strictObject({
  status: z.literal('SOURCE_PREPARED'),
  snapshotId: z.uuidv7(),
  manifestDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  expiresAtNs: z
    .string()
    .regex(/^[1-9][0-9]{0,19}$/u)
    .refine((value) => BigInt(value) <= 18_446_744_073_709_551_615n),
});
export type RuntimePublication = z.infer<typeof runtimePublicationSchema>;
