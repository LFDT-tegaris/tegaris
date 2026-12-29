import { z } from 'zod';
import {
  participantEnvelopeContext,
  participantEnvelopeSigningProfileDigest,
} from '../../../packages/security-kernel/src/identity-envelope/participant-generated.js';
import { identityEnvelopeProviderDescriptorSchema } from '../../../services/identity-service/src/domain/identity-envelope-signing-provider.js';

export const participantEnvelopeInstallationSchema = z
  .strictObject({
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    credentialId: z.uuidv7(),
    workloadId: z.uuidv7(),
    descriptor: identityEnvelopeProviderDescriptorSchema,
  })
  .superRefine((v, c) => {
    const d = v.descriptor;
    if (
      d.participantId !== v.participantId ||
      d.privacyDomainId !== v.privacyDomainId ||
      d.workloadCredentialId !== v.credentialId ||
      d.environmentId !== 'local' ||
      d.purposeCode !== participantEnvelopeContext.purposeCode ||
      d.profileDigest !== participantEnvelopeSigningProfileDigest ||
      d.reference !== `secret://local/participant-envelope-${v.participantId}#1` ||
      d.version !== '1' ||
      d.state !== 'ACTIVE'
    )
      c.addIssue({ code: 'custom', message: 'Participant envelope installation differs' });
  });
