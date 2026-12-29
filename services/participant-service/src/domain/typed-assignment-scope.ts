import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import {
  assertEnvelopeScopeNarrowing,
  encodeEnvelopeScope,
} from '../../../../packages/security-kernel/src/identity-envelope/codec.js';
import { canonicalAuthorizationDigest } from '../../../identity-service/src/contracts/authorization.js';
import {
  verifyTypedRuntimeEnvelope,
  type TypedRuntimeEnvelopeBytes,
} from '../../../identity-service/src/db/typed-runtime-envelope-verification.js';
import { envelopeScopeSchema } from '../contracts/envelope.js';
import type { Assignment } from './authority-kernel.js';
import { ParticipantKernelError } from './participant-errors.js';

/** Verify the reviewed permission and each signed parent facet without creating
 * a cross-product between service actions and actor invocation capabilities. */
export async function assertTypedAssignmentScope(
  client: PoolClient,
  value: Assignment,
  parent: TypedRuntimeEnvelopeBytes,
  privacyDomainId: string,
  facet: 'RUNTIME' | 'FACT_PRODUCER',
) {
  if (value.validUntil === null)
    throw new ParticipantKernelError(onboardingErrors.invalidAssignment);
  const permission = {
    participantId: value.participantId,
    privacyDomainIds: [...value.privacyDomainIds],
    actionIntentIds: [...value.actionIntentIds],
    capabilityIds: [...(value.capabilityIds ?? [])],
    resourceIds: [...value.resourceIds],
    riskClasses: [...value.riskClasses],
    validFrom: value.validFrom.toISOString(),
    validUntil: value.validUntil.toISOString(),
    makerCheckerRequired: value.makerCheckerRequired,
    stepUpRequired: value.stepUpRequired,
    onwardDelegationDepth: value.onwardDelegationDepth,
  };
  if (canonicalAuthorizationDigest(permission) !== value.scopeDigest)
    throw new ParticipantKernelError(onboardingErrors.invalidAssignment);
  const empty = {
    participantIds: [],
    privacyDomainIds: [],
    resourceIds: [],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: [],
  };
  const dimensions = {
    participantIds: [value.participantId],
    privacyDomainIds: permission.privacyDomainIds,
    resourceIds: permission.resourceIds,
    riskClasses: permission.riskClasses,
    dataClasses: [],
    targetProfileIds: [],
  };
  const scope = envelopeScopeSchema.parse({
    administration:
      facet === 'FACT_PRODUCER'
        ? { ...dimensions, actionIntentIds: permission.actionIntentIds }
        : { ...empty, actionIntentIds: [] },
    runtime:
      facet === 'FACT_PRODUCER'
        ? { ...empty, capabilityIds: [] }
        : {
            ...dimensions,
            capabilityIds: permission.capabilityIds,
          },
    validFromNs: (BigInt(value.validFrom.getTime()) * 1000000n).toString(),
    validUntilNs: (BigInt(value.validUntil.getTime()) * 1000000n).toString(),
    makerCheckerRequired: permission.makerCheckerRequired,
    stepUpRequired: permission.stepUpRequired,
    onwardDelegationDepth: permission.onwardDelegationDepth,
  });
  encodeEnvelopeScope(scope);
  const proposal = await verifyTypedRuntimeEnvelope(
    client,
    { participantId: value.participantId, privacyDomainId },
    parent,
  );
  assertEnvelopeScopeNarrowing(proposal.usable, scope);
  assertEnvelopeScopeNarrowing(proposal.grantable, scope);
}
