import type { PoolClient } from 'pg';
import { factArtifactUpdateOperation } from '../../../../packages/security-kernel/src/fact-types.js';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { TypedRuntimeEnvelopeBytes } from '../../../identity-service/src/db/typed-runtime-envelope-verification.js';
import { currentFactProducerSubject } from '../db/fact-producer-assignment-reads.js';
import { runtimeAssignmentCeilingCurrent } from '../db/runtime-assignment-reads.js';
import type { Assignment } from './authority-kernel.js';
import { ParticipantKernelError } from './participant-errors.js';
import { assertTypedAssignmentScope } from './typed-assignment-scope.js';

export function isFactProducerAssignment(value: Assignment): boolean {
  return (
    value.actionIntentIds.length === 1 &&
    value.actionIntentIds[0] === factArtifactUpdateOperation.actionIntentId
  );
}

/** A service grant uses the existing assignment operation and approval. It is
 * never a human administrative role or an actor-facing invocation grant. */
export async function assertFactProducerAssignment(
  client: PoolClient,
  value: Assignment,
  parent: TypedRuntimeEnvelopeBytes,
  privacyDomainId: string,
) {
  if (
    !isFactProducerAssignment(value) ||
    (value.capabilityIds?.length ?? 0) !== 0 ||
    value.roleId !== undefined ||
    value.groupId !== undefined ||
    value.onwardDelegationDepth !== 0 ||
    value.makerCheckerRequired ||
    value.stepUpRequired ||
    value.privacyDomainIds.length !== 1 ||
    value.privacyDomainIds[0] !== privacyDomainId ||
    value.riskClasses.length !== 1 ||
    value.riskClasses[0] !== 'STANDARD' ||
    value.resourceIds.length === 0 ||
    value.resourceIds.length > 256 ||
    value.resourceIds.some(
      (id, index) =>
        !/^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
          id,
        ) ||
        (index > 0 && value.resourceIds[index - 1]! >= id),
    ) ||
    !(await currentFactProducerSubject(client, value.participantId, value.principalId)) ||
    !(await runtimeAssignmentCeilingCurrent(client, value.authorityEnvelopeId))
  )
    throw new ParticipantKernelError(onboardingErrors.invalidAssignment);
  await assertTypedAssignmentScope(client, value, parent, privacyDomainId, 'FACT_PRODUCER');
}
