import { z } from 'zod';
import { readBlockAuthoritySchema } from './read-block-authority.js';
import {
  digestSchema,
  uuidSchema,
  resourceUrnSchema,
  updateRuntimeTargetSchema,
} from '../resource-contracts.js';

const revision = z
  .string()
  .regex(/^[1-9][0-9]{0,18}$/u)
  .refine(
    (value) => value.length < 19 || value <= '9223372036854775807',
    'Revision exceeds the supported store range',
  );
const resourceRef = resourceUrnSchema.refine((value) => value.startsWith('urn:openpc:resource:'));
export const ciglProfileSelectionSchema = z.strictObject({
  profileId: resourceRef,
  profileRevision: revision,
  profileDigest: digestSchema,
  compilationArtifactDigest: digestSchema,
  grantSourcesDigest: digestSchema,
});
export const activateCiglProfilesSchema = updateRuntimeTargetSchema
  .omit({ replacementDigest: true })
  .extend({
    targetRef: resourceRef,
    expectedRevision: revision,
    expectedGenerationDigest: digestSchema,
    participantEpoch: revision,
    configurationTransition: z
      .strictObject({
        expectedConfigurationDigest: digestSchema,
        configurationInputId: uuidSchema,
        configurationDigest: digestSchema,
        writeBudgetProviderId: uuidSchema.optional(),
        readBlockAuthority: readBlockAuthoritySchema.optional(),
      })
      .refine(
        (transition) => transition.expectedConfigurationDigest !== transition.configurationDigest,
        'Configuration transition requires a distinct successor input',
      )
      .optional(),
    policyRenewal: z
      .strictObject({
        activationOccurrenceRef: resourceRef,
        expectedRevision: revision,
        policyGenerationDigest: digestSchema,
      })
      .optional(),
    profiles: z
      .array(ciglProfileSelectionSchema)
      .min(1)
      .max(64)
      .refine(
        (profiles) =>
          profiles.every(
            (profile, index) => index === 0 || profiles[index - 1]!.profileId < profile.profileId,
          ),
        'Profiles must be unique and ordered by profileId',
      ),
  })
  .strict();
export type CiglProfileSelection = z.infer<typeof ciglProfileSelectionSchema>;
export type ActivateCiglProfiles = z.infer<typeof activateCiglProfilesSchema>;
