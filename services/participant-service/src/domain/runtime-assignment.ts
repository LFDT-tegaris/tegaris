import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { TypedRuntimeEnvelopeBytes } from '../../../identity-service/src/db/typed-runtime-envelope-verification.js';
import { assertTypedAssignmentScope } from './typed-assignment-scope.js';
import {
  readRuntimeAssignmentSubjectRole,
  runtimeAssignmentCeilingCurrent,
} from '../db/runtime-assignment-reads.js';
import type { Assignment } from './authority-kernel.js';
import { ParticipantKernelError } from './participant-errors.js';

/** Management authority approves this exact grant. Runtime permission is bounded
 * by its real typed parent, explicit role and current terminal contribution. */
export async function assertRuntimeAssignment(
  client: PoolClient,
  value: Assignment,
  parent: TypedRuntimeEnvelopeBytes,
  privacyDomainId: string,
) {
  const denied = () => new ParticipantKernelError(onboardingErrors.invalidAssignment);
  if (
    value.actionIntentIds.length !== 0 ||
    !value.roleId ||
    value.groupId !== undefined ||
    value.privacyDomainIds.length !== 1 ||
    value.privacyDomainIds[0] !== privacyDomainId ||
    value.validUntil === null ||
    !(await runtimeAssignmentCeilingCurrent(client, value.authorityEnvelopeId))
  )
    throw denied();
  const role = await readRuntimeAssignmentSubjectRole(client, {
    participantId: value.participantId,
    principalId: value.principalId,
    roleId: value.roleId,
  });
  if (
    !role ||
    !(value.capabilityIds ?? []).every((capability) => role.capabilityIds.includes(capability))
  )
    throw denied();
  await assertTypedAssignmentScope(client, value, parent, privacyDomainId, 'RUNTIME');
}
