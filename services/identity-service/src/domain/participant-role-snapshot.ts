import type { PoolClient } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

import {
  invitationRoleSnapshotSchema,
  type InvitationCandidate,
} from '../contracts/invitation-operations.js';
import { IdentityKernelError } from './identity-errors.js';
import { participantAdministrationRootSchema } from './participant-administration-root.js';
import { participantRoleActionIntents } from '../../../../packages/security-kernel/src/participant-administration-permissions.js';

/** Capture the exact role and Participant ceiling the checker will approve. */
export async function readParticipantRoleSnapshot(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  roleId: string,
) {
  const rows = await client.query<{
    authority_role_id: string;
    row_version: string;
    display_name: string;
    action_intent_ids: string[];
    permission_operation_ids: string[];
    root_id: string;
    semantic_digest: Buffer;
    document: unknown;
  }>(
    `select role.authority_role_id,role.row_version::text,role.display_name,role.action_intent_ids,role.permission_operation_ids,
      root.root_id,root.semantic_digest,root.document
     from control.authority_role role join control.participant_administration_root root
      on root.participant_id=role.participant_id and root.privacy_domain_id=$3
     where role.participant_id=$1 and role.authority_role_id=$2 and role.state='ACTIVE'
     for share of role`,
    [participantId, roleId, privacyDomainId],
  );
  if (rows.rowCount !== 1 || !rows.rows[0])
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const row = rows.rows[0];
  const root = participantAdministrationRootSchema.parse(row.document);
  if (
    root.participantId !== participantId ||
    root.privacyDomainId !== privacyDomainId ||
    root.rootId !== row.root_id ||
    root.validUntilMs <= Date.now() ||
    (row.permission_operation_ids.length === 0
      ? row.action_intent_ids.some((action) => !root.actionIntentIds.includes(action))
      : JSON.stringify(participantRoleActionIntents(row.permission_operation_ids)) !==
        JSON.stringify(row.action_intent_ids))
  )
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  return invitationRoleSnapshotSchema.parse({
    roleId: row.authority_role_id,
    roleName: row.display_name,
    roleRevision: row.row_version,
    actionIntentIds: row.action_intent_ids,
    ...(row.permission_operation_ids.length > 0
      ? { permissionOperationIds: row.permission_operation_ids }
      : {}),
    administrationRootId: row.root_id,
    administrationRootDigest: `sha256:${row.semantic_digest.toString('hex')}`,
    privacyDomainId,
    validUntil: new Date(root.validUntilMs).toISOString(),
  });
}

/** An invitation's initial role must permit the new member to sign in. */
export async function readInvitationRoleSnapshot(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  roleId: string,
) {
  const role = await readParticipantRoleSnapshot(client, participantId, privacyDomainId, roleId);
  if (!role.actionIntentIds.includes(onboardingActions.createSession))
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  return role;
}

export function requireInvitationRoleSnapshot(candidate: InvitationCandidate) {
  if (!candidate.roleSnapshot) throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  return candidate.roleSnapshot;
}
