import { z } from 'zod';
import { businessTransitionProfiles } from '../../../packages/security-kernel/src/business-transition/profiles.generated.js';
import { runtimeCeilingOperation } from '../../../packages/security-kernel/src/runtime-ceiling-operation.js';
import { businessProviderDescriptorSchema } from '../../../services/identity-service/src/domain/business-signing-provider.js';

/** Matches the retained local Control API mTLS transport; no new user account. */
export const platformCeilingScope = Object.freeze({
  participantId: '018f0000-0000-7000-8000-000000000101',
  privacyDomainId: '018f0000-0000-7000-8000-000000000201',
  credentialId: '018f0000-0000-7000-8000-000000000195',
  workloadId: '018f0000-0000-7000-8000-000000000196',
});

export function platformCeilingProfile() {
  const profiles = businessTransitionProfiles.filter(
    (profile) =>
      profile.catalogOperationId === runtimeCeilingOperation.catalogOperationId &&
      profile.actionIntentId === runtimeCeilingOperation.actionIntentId,
  );
  if (profiles.length !== 1 || !profiles[0])
    throw new Error('Exact Platform ceiling receipt profile unavailable');
  return profiles[0];
}

export const platformCeilingSigningSchema = z
  .strictObject({
    descriptor: businessProviderDescriptorSchema,
    profileDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  })
  .superRefine(({ descriptor: d, profileDigest }, context) => {
    if (
      d.participantId !== platformCeilingScope.participantId ||
      d.privacyDomainId !== platformCeilingScope.privacyDomainId ||
      d.workloadCredentialId !== platformCeilingScope.credentialId ||
      d.environmentId !== 'local' ||
      d.reference !== 'secret://local/platform-runtime-ceiling#1' ||
      d.version !== '1' ||
      d.state !== 'ACTIVE' ||
      profileDigest !== platformCeilingProfile().profileDigest
    )
      context.addIssue({ code: 'custom', message: 'Platform ceiling signing scope differs' });
  });

export type PlatformCeilingSigning = z.infer<typeof platformCeilingSigningSchema>;
