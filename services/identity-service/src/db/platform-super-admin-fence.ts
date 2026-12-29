import type { PoolClient } from 'pg';
import {
  platformAdministrationModel,
  platformSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';
import { platformAdministrativeOperationTarget } from '../domain/platform-administrative-operation.js';
import { verifyCurrentInitialPlatformGrant } from '../domain/platform-initial-grant-verifier.js';
import type { BoundAuthority, GrantAuthority } from './authority-fence.js';
import { isRuntimeCeilingGovernanceScope } from '../domain/platform-runtime-ceiling-governance.js';
import { readPlatformCataloguePermission } from './platform-catalogue-scope.js';

/** Class authority is considered only for a direct, session-bound Platform operation. */
export async function platformSuperAdminFenceEligible(
  client: PoolClient,
  participantId: string,
  authority: GrantAuthority | BoundAuthority,
): Promise<boolean> {
  if (!('sessionId' in authority)) return false;
  const catalogue = await readPlatformCataloguePermission(client, {
    ...authority,
    participantId,
    contextAssignmentId: authority.assignmentId,
  });
  if (catalogue?.valid === false) return false;
  const allowed =
    catalogue?.valid ||
    (await platformAdministrativeOperationTarget(client, {
      participantId,
      privacyDomainId: authority.privacyDomainId,
      catalogOperationId: authority.catalogOperationId,
      actionIntentId: authority.actionIntentId,
      resourceId: authority.resourceId,
    }));
  if (
    !allowed &&
    !(await isRuntimeCeilingGovernanceScope(
      client,
      participantId,
      authority.principalId,
      authority,
    ))
  )
    return false;

  const binding = await client.query(
    `select 1 from control.platform_initial_installation initial
     join control.platform_initial_operator operator on operator.installation_id=initial.installation_id
       and operator.participant_id=initial.participant_id and operator.principal_id=$2 and operator.state='ENROLLED'
     join control.session session on session.participant_id=initial.participant_id and session.principal_id=$2
       and session.session_id=$3 and session.state='ACTIVE' and session.context_mode='PLATFORM'
       and session.privacy_domain_id is null
     join control.assignment assignment on assignment.participant_id=initial.participant_id
       and assignment.assignment_id=$4 and assignment.principal_id=$2
       and assignment.authority_envelope_id=$5 and assignment.role_id is null
       and assignment.authority_group_id is null and assignment.onward_delegation_depth=0
     join control.authority_envelope envelope on envelope.participant_id=initial.participant_id
       and envelope.authority_envelope_id=assignment.authority_envelope_id
       and envelope.principal_id=$2 and envelope.platform_context_id=initial.platform_context_id
     where initial.participant_id=$1 and initial.state='ACTIVE'
       and initial.document->>'authorityClass'=$6 and initial.document->>'platformAuthorityModel'=$7`,
    [
      participantId,
      authority.principalId,
      authority.sessionId,
      authority.assignmentId,
      authority.authorityEnvelopeId,
      platformSuperAdminAuthority,
      platformAdministrationModel,
    ],
  );
  if (binding.rowCount !== 1) return false;
  const trustKeyFile =
    process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE ??
    process.env.PARTICIPANT_INITIAL_PLATFORM_TRUST_KEY_FILE ??
    process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE ??
    process.env.CONTROL_API_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (!trustKeyFile) throw new Error('Platform trust is unavailable');
  return Boolean(
    await verifyCurrentInitialPlatformGrant(client, {
      participantId,
      principalId: authority.principalId,
      envelopeId: authority.authorityEnvelopeId,
      assignmentId: authority.assignmentId,
      trustKeyFile,
      scopedRead: true,
    }),
  );
}
