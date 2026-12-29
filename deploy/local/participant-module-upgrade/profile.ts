import { z } from 'zod';
import { businessTransitionProfiles } from '../../../packages/security-kernel/src/business-transition/profiles.generated.js';
import { moduleSuccessorOperation } from '../../../packages/security-kernel/src/module-mutation-operations.js';
import { businessProviderDescriptorSchema } from '../../../services/identity-service/src/domain/business-signing-provider.js';

export function moduleUpgradeProfile() {
  const profiles = businessTransitionProfiles.filter(
    (profile) =>
      profile.catalogOperationId === moduleSuccessorOperation.catalogOperationId &&
      profile.actionIntentId === moduleSuccessorOperation.actionIntentId,
  );
  if (profiles.length !== 1 || !profiles[0])
    throw new Error('Exact module upgrade receipt profile unavailable');
  return profiles[0];
}
export const moduleUpgradeSigningSchema = z
  .strictObject({
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    credentialId: z.uuidv7(),
    workloadId: z.uuidv7(),
    descriptor: businessProviderDescriptorSchema,
    profileDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  })
  .superRefine((value, context) => {
    if (
      value.descriptor.participantId !== value.participantId ||
      value.descriptor.privacyDomainId !== value.privacyDomainId ||
      value.descriptor.workloadCredentialId !== value.credentialId ||
      value.descriptor.environmentId !== 'local' ||
      value.descriptor.reference !==
        `secret://local/participant-module-upgrade-${value.participantId}#1` ||
      value.descriptor.version !== '1' ||
      value.descriptor.state !== 'ACTIVE' ||
      value.profileDigest !== moduleUpgradeProfile().profileDigest
    )
      context.addIssue({ code: 'custom', message: 'Module upgrade signing scope differs' });
  });
export type ModuleUpgradeSigning = z.infer<typeof moduleUpgradeSigningSchema>;
