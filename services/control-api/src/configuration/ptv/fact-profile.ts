import { z } from 'zod';

const digest = z.string().regex(/^[0-9a-f]{64}$/u);
const uuid = z.uuidv7();
const canonicalChainId = z
  .string()
  .regex(/^[1-9][0-9]{0,19}$/u)
  .refine((value) => BigInt(value) <= 18_446_744_073_709_551_615n);

/** Closed source data, independently authenticated by Fact Bridge at use.
 * No setting here grants the producer an action or makes a provider qualified.
 * Native PtvFactAdmissionProfile consumes this same canonical JSON projection.
 */
export const ptvFactAdmissionProfileSchema = z
  .strictObject({
    version: z.union([z.literal(1), z.literal(2)]),
    profileId: uuid,
    participantId: uuid,
    privacyDomainId: uuid,
    runtimeTargetId: uuid,
    factProducerWorkloadId: z
      .string()
      .regex(
        /^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
    chainId: canonicalChainId,
    networkId: z
      .string()
      .min(1)
      .max(256)
      .refine(
        (value) =>
          !Array.from(value).some((character) => {
            const code = character.charCodeAt(0);
            return code < 32 || (code >= 127 && code <= 159);
          }),
      ),
    genesisDigest: digest,
    providers: z
      .array(z.strictObject({ providerProfileId: uuid, providerProfileDigest: digest }))
      .min(1)
      .max(16)
      .refine(
        (providers) =>
          providers.every(
            (provider, index) =>
              index === 0 || providers[index - 1]!.providerProfileId < provider.providerProfileId,
          ) &&
          new Set(providers.map((provider) => provider.providerProfileDigest)).size ===
            providers.length,
      ),
    finality: z.strictObject({
      ruleId: z
        .string()
        .regex(
          /^urn:openpc:finality-rule:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
        ),
      confirmations: z.number().int().min(1).max(2_147_483_647),
      requiredObservations: z.number().int().min(1).max(16),
    }),
    maximumStalenessMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  })
  .superRefine((profile, context) => {
    if (profile.finality.requiredObservations > profile.providers.length)
      context.addIssue({
        code: 'custom',
        path: ['finality', 'requiredObservations'],
        message: 'Insufficient configured independent providers',
      });
  });

export type PtvFactAdmissionProfile = z.infer<typeof ptvFactAdmissionProfileSchema>;
