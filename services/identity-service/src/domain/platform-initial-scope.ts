import { createHash } from 'node:crypto';
import {
  encodeEnvelopeScope,
  platformEnvelopeScopeDigest,
  platformEnvelopeScopePreimage,
  type EnvelopeScope,
} from '../../../../packages/security-kernel/src/index.js';
import { encodeInitialPlatformTrust, type InitialPlatformTrust } from './platform-initial-trust.js';
import type { PlatformProvisioningPolicy } from './platform-provisioning-policy.js';

/** The root covers only Platform actions in its installation context. Future
 * Participant administration is separately bounded by the signed policy. */
export function initialPlatformScope(
  trust: InitialPlatformTrust,
  policy: PlatformProvisioningPolicy,
) {
  const dimensions = {
    participantIds: [trust.participantId],
    privacyDomainIds: [trust.privacyDomainId],
    resourceIds: [trust.resourceScope],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: ['HIGH', 'LOW', 'STANDARD'] as ('HIGH' | 'LOW' | 'STANDARD')[],
  };
  const empty = {
    participantIds: [],
    privacyDomainIds: [],
    resourceIds: [],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: [],
  };
  const grantable: EnvelopeScope = {
    administration: { ...dimensions, actionIntentIds: [...trust.actionIntentIds] },
    runtime: { ...empty, capabilityIds: [] },
    validFromNs: (BigInt(trust.issuedAtMs) * 1_000_000n).toString(),
    validUntilNs: (BigInt(policy.authorityValidUntilMs) * 1_000_000n).toString(),
    makerCheckerRequired: true,
    stepUpRequired: true,
    onwardDelegationDepth: 0,
  };
  const installationDigest = `sha256:${createHash('sha256').update(encodeInitialPlatformTrust(trust)).digest('hex')}`;
  const admission = {
    platformContextId: trust.platformContextId,
    ownerParticipantId: trust.participantId,
    installationPrivacyDomainId: trust.privacyDomainId,
    platformAuthorityEpoch: '1',
    environmentId: 'local',
    installationDigest,
    grantable,
  };
  return {
    installationDigest,
    scopeCbor: encodeEnvelopeScope(grantable),
    admissionPreimage: platformEnvelopeScopePreimage(admission),
    admissionDigest: platformEnvelopeScopeDigest(admission),
  };
}
