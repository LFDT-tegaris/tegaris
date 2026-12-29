import type { Pool } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { fenceBoundAuthorities, type BoundAuthority } from '../db/authority-fence.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { IdentityKernel, IdentityKernelError } from './identity-kernel.js';
import { localOperationId } from './local-operation-id.js';
import { prepareParticipantRoleAssignmentAuthority } from './participant-role-assignment-preparation.js';
import { projectParticipantRoleAssignment } from './participant-role-assignment-projection.js';
import { authorizeLocalPolicyAction } from './policy-authorization.js';

/** Preview does not sign, persist, or grant authority. Commit rechecks every bound value. */
export async function previewParticipantRoleAssignment(
  pool: Pool,
  kernel: IdentityKernel,
  input: { sessionToken: string; privacyDomainId: string; principalId: string; roleId: string },
) {
  const session = await kernel.sessionSnapshot(input.sessionToken);
  if (session.contextMode !== 'PARTICIPANT' || session.privacyDomainId !== input.privacyDomainId)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const assignmentId = localOperationId();
  const envelopeId = localOperationId();
  const authority = await authorizeLocalPolicyAction(pool, kernel, {
    sessionToken: input.sessionToken,
    privacyDomainId: input.privacyDomainId,
    actionIntentId: onboardingActions.createMember,
    catalogOperationId: onboardingOperations.createAssignment,
    resourceId: assignmentId,
    stepUpRequired: false,
  });
  const maker: BoundAuthority = {
    principalId: authority.principalId,
    sessionId: authority.sessionId,
    sessionEpoch: authority.sessionEpoch,
    participantEpoch: authority.participantEpoch,
    principalEpoch: authority.principalEpoch,
    assignmentId: authority.assignmentId,
    assignmentRowVersion: authority.assignmentRowVersion,
    authorityEnvelopeId: authority.authorityEnvelopeId,
    authorityEpoch: authority.authorityEpoch,
    delegationEpoch: authority.delegationEpoch,
    privacyDomainId: input.privacyDomainId,
    actionIntentId: onboardingActions.createMember,
    catalogOperationId: onboardingOperations.createAssignment,
    resourceId: assignmentId,
  };
  return runScopedTransaction(
    pool,
    {
      participantId: session.participantId,
      privacyDomainId: input.privacyDomainId,
      actionIntentId: onboardingActions.createMember,
    },
    localOperationId,
    async (client) => {
      await fenceBoundAuthorities(client, session.participantId, [maker], {
        principal: [{ id: input.principalId }],
        authority_role: [{ id: input.roleId }],
      });
      const time = await client.query<{ now_ms: string }>(
        `select floor(extract(epoch from clock_timestamp())*1000)::bigint::text now_ms`,
      );
      const validFromMs = Number(time.rows[0]?.now_ms);
      if (!Number.isSafeInteger(validFromMs))
        throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
      const { artifact, scopeDigest } = await prepareParticipantRoleAssignmentAuthority(
        client,
        kernel,
        {
          participantId: session.participantId,
          privacyDomainId: input.privacyDomainId,
          principalId: input.principalId,
          roleId: input.roleId,
          envelopeId,
          assignmentId,
          validFromMs,
          maker,
        },
      );
      return projectParticipantRoleAssignment(artifact, scopeDigest);
    },
  );
}
