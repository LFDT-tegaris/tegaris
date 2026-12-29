import type { z } from 'zod';
import {
  updateProviderProfileSchema,
  providerRenewalAuthorizationSchema,
} from '../../../../../services/control-api/src/configuration/resource-contracts';

export interface ProviderChangeSummary {
  providerRef: string;
  expectedRevision: string;
  replacementFingerprint: string;
  renewalAuthorization?: z.infer<typeof providerRenewalAuthorizationSchema>;
  current: { revision: string; behaviorFingerprint: string } | null;
}

/** Presentation only; the PATCH owner checks the revision and candidate again. */
export function providerChangeSummary(
  body: unknown,
  providerRef: string,
  current: ProviderChangeSummary['current'],
): ProviderChangeSummary {
  const candidate = updateProviderProfileSchema
    .pick({ expectedRevision: true, replacementDigest: true, renewalAuthorization: true })
    .strip()
    .parse(body);
  return {
    providerRef,
    expectedRevision: candidate.expectedRevision,
    replacementFingerprint: candidate.replacementDigest,
    ...(candidate.renewalAuthorization === undefined
      ? {}
      : { renewalAuthorization: candidate.renewalAuthorization }),
    current:
      current === null
        ? null
        : {
            revision: current.revision,
            behaviorFingerprint: current.behaviorFingerprint,
          },
  };
}
