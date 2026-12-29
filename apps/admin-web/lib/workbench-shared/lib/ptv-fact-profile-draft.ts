import {
  ptvFactAdmissionProfileSchema,
  type PtvFactAdmissionProfile,
} from '../../../../../services/control-api/src/configuration/ptv/fact-profile';
import { z } from 'zod';

export function initialPtvFactProfile(participantId: string, privacyDomainId: string): string {
  const profile: PtvFactAdmissionProfile = {
    version: 1,
    profileId: '',
    participantId: participantId.replace('urn:openpc:participant:', ''),
    privacyDomainId: privacyDomainId.replace('urn:openpc:privacy-domain:', ''),
    runtimeTargetId: '',
    factProducerWorkloadId: '',
    chainId: '',
    networkId: '',
    genesisDigest: '',
    providers: [{ providerProfileId: '', providerProfileDigest: '' }],
    finality: { ruleId: '', confirmations: 1, requiredObservations: 1 },
    maximumStalenessMs: 300_000,
  };
  return JSON.stringify(profile);
}

export function normalizePtvFactProfile(value: unknown): PtvFactAdmissionProfile {
  // Provider ordering is canonical, independent of the order entered in the form.
  const profile = z
    .object({
      providers: z.array(z.object({ providerProfileId: z.string() }).passthrough()),
    })
    .passthrough();
  // Validate the full closed contract after ordering; duplicate references still fail.
  const draft = profile.parse(value);
  return ptvFactAdmissionProfileSchema.parse({
    ...draft,
    providers: [...draft.providers].sort((left, right) =>
      left.providerProfileId.localeCompare(right.providerProfileId),
    ),
  });
}
