import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';

import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { assertGrantAdmission } from '../../../participant-service/src/domain/grant-admission.js';
import type { Assignment } from '../../../participant-service/src/domain/authority-kernel.js';
import type { InvitationRoleSnapshot } from '../contracts/invitation-operations.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';
import { localOperationId } from './local-operation-id.js';
import { readActiveBootstrapConfirmations } from './participant-bootstrap-confirmations.js';
import { assertParticipantAdministrationRoot } from './participant-administration-root-verifier.js';
import { activateInvitedMember } from './invitation-membership-activation.js';
import { encodeParticipantRoleGrant, type ParticipantRoleGrant } from './participant-role-grant.js';
import {
  encodeParticipantInvitationRoleGrantV2,
  type ParticipantInvitationRoleGrantV2,
} from './participant-invitation-role-grant-v2.js';
import type { InvitationAuthority } from './invitation-authority.js';
import type { IdentityRuntimeEvidenceSigner } from './identity-kernel.js';
import type { InitialParticipantGrantVerifier } from './initial-participant-authority-verifier.js';

/** The caller has already verified the invitation, OIDC identity, approval and role snapshot. */
export async function issueInvitationRoleGrant(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    invitationId: string;
    operationId: string;
    principalId: string;
    principalState: string;
    principalEpoch: string;
    participantEpoch: string;
    role: InvitationRoleSnapshot;
    authority: InvitationAuthority;
    now: Date;
    signer: IdentityRuntimeEvidenceSigner;
    verifier: InitialParticipantGrantVerifier;
  },
): Promise<{ principalEpoch: string }> {
  const denied = () => new IdentityKernelError(onboardingErrors.invalidAuthentication);
  const selected = await client.query<{
    mandate_id: string;
    semantic_digest: Buffer;
  }>(
    `select mandate_id,semantic_digest from control.participant_administration_root
     where participant_id=$1 and privacy_domain_id=$2 and root_id=$3`,
    [input.participantId, input.privacyDomainId, input.role.administrationRootId],
  );
  if (selected.rowCount !== 1 || !selected.rows[0]) throw denied();
  const rootRow = selected.rows[0];
  const confirmations = await readActiveBootstrapConfirmations(
    client,
    input.participantId,
    rootRow.mandate_id,
  );
  const root = await assertParticipantAdministrationRoot(client, input.verifier, {
    participantId: input.participantId,
    mandateId: rootRow.mandate_id,
    confirmations: confirmations.map((value) => value.digest),
  });
  if (
    `sha256:${rootRow.semantic_digest.toString('hex')}` !== input.role.administrationRootDigest ||
    root.rootId !== input.role.administrationRootId ||
    root.validUntilMs !== Date.parse(input.role.validUntil) ||
    root.validUntilMs <= input.now.getTime() ||
    (!input.role.permissionOperationIds &&
      input.role.actionIntentIds.some((action) => !root.actionIntentIds.includes(action)))
  )
    throw denied();
  const existing = await client.query(
    `select 1 from control.assignment where participant_id=$1 and principal_id=$2
      and role_id=$3 and state in ('ACTIVE','SUSPENDED') limit 1`,
    [input.participantId, input.principalId, `urn:openpc:role:${input.role.roleId}`],
  );
  if (existing.rowCount) throw denied();
  const principalEpoch = await activateInvitedMember(client, {
    participantId: input.participantId,
    principalId: input.principalId,
    state: input.principalState,
    epoch: input.principalEpoch,
  });
  const envelopeId = localOperationId();
  const assignmentId = localOperationId();
  const value: ParticipantRoleGrant = {
    participantId: input.participantId,
    privacyDomainId: input.privacyDomainId,
    principalId: input.principalId,
    invitationId: input.invitationId,
    approvalRequestId: input.authority.approvalRequestId,
    candidateDigest: input.authority.candidateDigest,
    rootId: root.rootId,
    rootDigest: input.role.administrationRootDigest,
    roleId: input.role.roleId,
    roleRevision: input.role.roleRevision,
    envelopeId,
    assignmentId,
    participantEpoch: input.participantEpoch,
    principalEpoch,
    actionIntentIds: input.role.actionIntentIds,
    validFromMs: input.now.getTime(),
    validUntilMs: root.validUntilMs,
  };
  const valueV2: ParticipantInvitationRoleGrantV2 | undefined = input.role.permissionOperationIds
    ? { ...value, permissionOperationIds: input.role.permissionOperationIds }
    : undefined;
  if (
    valueV2
      ? !input.signer.signParticipantInvitationRoleGrantV2 ||
        !input.signer.verifyParticipantInvitationRoleGrantV2
      : !input.signer.signParticipantRoleGrant || !input.signer.verifyParticipantRoleGrant
  )
    throw denied();
  const payload = valueV2
    ? encodeParticipantInvitationRoleGrantV2(valueV2)
    : encodeParticipantRoleGrant(value);
  const signed = valueV2
    ? await input.signer.signParticipantInvitationRoleGrantV2!(valueV2)
    : await input.signer.signParticipantRoleGrant!(value);
  const verified = valueV2
    ? await input.signer.verifyParticipantInvitationRoleGrantV2!(valueV2, signed.coseSign1)
    : await input.signer.verifyParticipantRoleGrant!(value, signed.coseSign1);
  if (
    !signed.evidenceCbor.equals(payload) ||
    !signed.evidenceDigest.equals(createHash('sha256').update(payload).digest()) ||
    !verified
  )
    throw denied();
  const resourceScope = initialParticipantAdministrationScope(input.participantId);
  const until = new Date(value.validUntilMs);
  const risks: Assignment['riskClasses'] = initialParticipantAdministrationRiskClasses;
  await client.query(
    `insert into control.authority_envelope(authority_envelope_id,participant_id,principal_id,maker_principal_id,checker_principal_id,
     authority_epoch,delegation_epoch,state,valid_from,valid_until,semantic_cbor,semantic_digest,cose_sign1,
     privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,
     last_mutation_operation_id,platform_context_id,platform_authority_epoch)
     values($1,$2,$3,$4,$5,$6,0,'ACTIVE',$7,$8,$9,$10,$11,$12,$13,$14,$15,true,true,0,$16,$17,$18)`,
    [
      envelopeId,
      input.participantId,
      input.principalId,
      input.authority.signers[0].principalId,
      input.authority.signers[1].principalId,
      input.participantEpoch,
      input.now,
      until,
      payload,
      signed.evidenceDigest,
      signed.coseSign1,
      [input.privacyDomainId],
      value.actionIntentIds,
      [resourceScope],
      risks,
      input.operationId,
      root.platformContextId,
      root.platformAuthorityEpoch,
    ],
  );
  const assignment: Assignment = {
    id: assignmentId,
    participantId: input.participantId,
    principalId: input.principalId,
    authorityEnvelopeId: envelopeId,
    roleId: `urn:openpc:role:${input.role.roleId}`,
    state: 'ACTIVE',
    delegationEpoch: '0',
    scopeDigest: `sha256:${signed.evidenceDigest.toString('hex')}`,
    privacyDomainIds: [input.privacyDomainId],
    actionIntentIds: value.actionIntentIds,
    resourceIds: [resourceScope],
    riskClasses: risks,
    makerCheckerRequired: true,
    stepUpRequired: true,
    onwardDelegationDepth: 0,
    validFrom: input.now,
    validUntil: until,
  };
  await assertGrantAdmission(client, assignment);
  await client.query(
    `insert into control.assignment(assignment_id,participant_id,principal_id,authority_envelope_id,role_id,delegation_epoch,scope_digest,valid_during,state,
     created_by_principal_id,privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,last_mutation_operation_id)
     values($1,$2,$3,$4,$5,0,$6,tstzrange($7,$8,'[)'),'ACTIVE',$9,$10,$11,$12,$13,true,true,0,$14)`,
    [
      assignmentId,
      input.participantId,
      input.principalId,
      envelopeId,
      assignment.roleId,
      signed.evidenceDigest,
      input.now,
      until,
      input.authority.signers[0].principalId,
      [input.privacyDomainId],
      value.actionIntentIds,
      [resourceScope],
      risks,
      input.operationId,
    ],
  );
  await client.query(
    `insert into control.participant_role_grant(envelope_id,participant_id,privacy_domain_id,invitation_id,assignment_id,root_id,membership_id,document)
     values($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      envelopeId,
      input.participantId,
      input.privacyDomainId,
      input.invitationId,
      assignmentId,
      root.rootId,
      input.principalId,
      valueV2 ? { ...valueV2, schemaVersion: 2 } : value,
    ],
  );
  return { principalEpoch };
}
