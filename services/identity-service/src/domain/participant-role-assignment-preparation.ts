import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { BoundAuthority } from '../db/authority-fence.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  type InitialParticipantGrantVerifier,
  verifyCurrentInitialParticipantAuthority,
} from './initial-participant-authority-verifier.js';
import { assertParticipantAdministrationRoot } from './participant-administration-root-verifier.js';
import { readActiveBootstrapConfirmations } from './participant-bootstrap-confirmations.js';
import {
  isProtectedAdministrator,
  isProtectedAdministratorRole,
} from './protected-administrators.js';
import { assertRoleGrantBounds } from './role-grant-bounds.js';
import { readParticipantRoleSnapshot } from './participant-role-snapshot.js';
import {
  encodeParticipantRoleAssignmentAuthority,
  type ParticipantRoleAssignmentAuthority,
} from './participant-role-assignment-authority.js';
import {
  encodeParticipantRoleAssignmentAuthorityV2,
  type ParticipantRoleAssignmentAuthorityV2,
} from './participant-role-assignment-authority-v2.js';

/** Caller fences the real maker, target, role and Participant before reading this bound. */
export async function prepareParticipantRoleAssignmentAuthority(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    roleId: string;
    envelopeId: string;
    assignmentId: string;
    validFromMs: number;
    maker: BoundAuthority;
  },
): Promise<
  | { version: 1; artifact: ParticipantRoleAssignmentAuthority; scopeDigest: string }
  | { version: 2; artifact: ParticipantRoleAssignmentAuthorityV2; scopeDigest: string }
> {
  if (
    input.maker.privacyDomainId !== input.privacyDomainId ||
    (await isProtectedAdministrator(client, input.participantId, input.principalId)) ||
    (await isProtectedAdministratorRole(client, input.participantId, input.roleId))
  )
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const role = await readParticipantRoleSnapshot(
    client,
    input.participantId,
    input.privacyDomainId,
    input.roleId,
  );
  const existing = await client.query(
    `select 1 from control.assignment where participant_id=$1 and principal_id=$2
      and role_id=$3 and state in ('ACTIVE','SUSPENDED') limit 1`,
    [input.participantId, input.principalId, `urn:openpc:role:${input.roleId}`],
  );
  if (existing.rowCount !== 0) throw new IdentityKernelError(onboardingErrors.invalidAssignment);
  await verifyCurrentInitialParticipantAuthority(client, verifier, {
    participantId: input.participantId,
    principalId: input.maker.principalId,
    envelopeId: input.maker.authorityEnvelopeId,
    assignmentId: input.maker.assignmentId,
  });
  await assertRoleGrantBounds(client, input.participantId, input.maker, role, verifier);
  const selected = await client.query<{
    mandate_id: string;
    principal_epoch: string;
    participant_epoch: string;
    now_ms: string;
  }>(
    `select root.mandate_id,principal.authority_epoch::text principal_epoch,
       participant.authority_epoch::text participant_epoch,
       floor(extract(epoch from clock_timestamp())*1000)::bigint::text now_ms
     from control.participant_administration_root root
     join control.participant participant on participant.participant_id=root.participant_id and participant.state='ACTIVE'
     join control.principal principal on principal.participant_id=root.participant_id
       and principal.principal_id=$3 and principal.kind='USER' and principal.state='ACTIVE'
     join control.participant_membership membership on membership.participant_id=principal.participant_id
       and membership.membership_id=principal.principal_id
     where root.participant_id=$1 and root.privacy_domain_id=$2 and root.root_id=$4`,
    [input.participantId, input.privacyDomainId, input.principalId, role.administrationRootId],
  );
  if (selected.rowCount !== 1 || !selected.rows[0])
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const row = selected.rows[0];
  const confirmations = await readActiveBootstrapConfirmations(
    client,
    input.participantId,
    row.mandate_id,
  );
  const root = await assertParticipantAdministrationRoot(client, verifier, {
    participantId: input.participantId,
    mandateId: row.mandate_id,
    confirmations: confirmations.map((confirmation) => confirmation.digest),
  });
  if (
    input.validFromMs < root.validFromMs ||
    input.validFromMs > Number(row.now_ms) ||
    root.validUntilMs <= Number(row.now_ms)
  )
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const artifact: ParticipantRoleAssignmentAuthority = {
    participantId: input.participantId,
    privacyDomainId: input.privacyDomainId,
    principalId: input.principalId,
    rootId: role.administrationRootId,
    rootDigest: role.administrationRootDigest,
    roleId: role.roleId,
    roleRevision: role.roleRevision,
    envelopeId: input.envelopeId,
    assignmentId: input.assignmentId,
    participantEpoch: row.participant_epoch,
    principalEpoch: row.principal_epoch,
    actionIntentIds: role.actionIntentIds,
    validFromMs: input.validFromMs,
    validUntilMs: root.validUntilMs,
  };
  if (role.permissionOperationIds) {
    const scoped = { ...artifact, permissionOperationIds: role.permissionOperationIds };
    return {
      version: 2,
      artifact: scoped,
      scopeDigest: `sha256:${createHash('sha256').update(encodeParticipantRoleAssignmentAuthorityV2(scoped)).digest('hex')}`,
    };
  }
  return {
    version: 1,
    artifact,
    scopeDigest: `sha256:${createHash('sha256').update(encodeParticipantRoleAssignmentAuthority(artifact)).digest('hex')}`,
  };
}
