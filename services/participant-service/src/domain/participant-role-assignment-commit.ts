import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';

import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { canonicalAuthorizationDigest } from '../../../identity-service/src/contracts/authorization.js';
import type { SignedParticipantRoleAssignment } from '../../../identity-service/src/contracts/participant-role-assignment-rpc.js';
import type { SignParticipantRoleAssignmentRequest } from '../../../identity-service/src/contracts/participant-role-assignment-rpc.js';
import type { BoundAuthority } from '../../../identity-service/src/db/authority-fence.js';
import type { InitialParticipantGrantVerifier } from '../../../identity-service/src/domain/initial-participant-authority-verifier.js';
import { assertParticipantAdministrationRoot } from '../../../identity-service/src/domain/participant-administration-root-verifier.js';
import { readActiveBootstrapConfirmations } from '../../../identity-service/src/domain/participant-bootstrap-confirmations.js';
import {
  encodeParticipantRoleAssignmentAuthority,
  type ParticipantRoleAssignmentAuthority,
} from '../../../identity-service/src/domain/participant-role-assignment-authority.js';
import {
  encodeParticipantRoleAssignmentAuthorityV2,
  type ParticipantRoleAssignmentAuthorityV2,
} from '../../../identity-service/src/domain/participant-role-assignment-authority-v2.js';
import { prepareParticipantRoleAssignmentAuthority } from '../../../identity-service/src/domain/participant-role-assignment-preparation.js';
import { projectParticipantRoleAssignment } from '../../../identity-service/src/domain/participant-role-assignment-projection.js';
import { assignmentFromRow, type AssignmentRow } from './authority-records.js';
import type { Assignment } from './authority-kernel.js';
import { assertGrantAdmission } from './grant-admission.js';
import { ParticipantKernelError } from './participant-errors.js';

export interface ParticipantRoleAssignmentRuntime {
  signApproved(
    request: SignParticipantRoleAssignmentRequest,
  ): Promise<SignedParticipantRoleAssignment>;
  verifySigned(
    value: ParticipantRoleAssignmentAuthority,
    signature: Buffer,
    signerKeyDigest?: Buffer,
  ): boolean;
  verifySignedV2(
    value: ParticipantRoleAssignmentAuthorityV2,
    signature: Buffer,
    signerKeyDigest?: Buffer,
  ): boolean;
}

/** Caller holds maker, checker, Participant, member and role fences in its mutation. */
export async function commitParticipantRoleAssignment(
  client: PoolClient,
  input: {
    assignment: Assignment;
    operationId: string;
    approvalRequestId: string;
    candidateDigest: string;
    maker: BoundAuthority;
    checkerPrincipalId: string;
    verifier: InitialParticipantGrantVerifier;
    signed: SignedParticipantRoleAssignment;
    verifySigned(
      value: ParticipantRoleAssignmentAuthority,
      signature: Buffer,
      signerKeyDigest: Buffer,
    ): boolean;
    verifySignedV2(
      value: ParticipantRoleAssignmentAuthorityV2,
      signature: Buffer,
      signerKeyDigest: Buffer,
    ): boolean;
  },
): Promise<Assignment> {
  const denied = () => new ParticipantKernelError(onboardingErrors.unavailableAuthority);
  const value = input.assignment;
  if (!value.roleId?.startsWith('urn:openpc:role:') || !value.validUntil) throw denied();
  const roleId = value.roleId.slice('urn:openpc:role:'.length);
  const prepared = await prepareParticipantRoleAssignmentAuthority(client, input.verifier, {
    participantId: value.participantId,
    privacyDomainId: input.maker.privacyDomainId,
    principalId: value.principalId,
    roleId,
    envelopeId: value.authorityEnvelopeId,
    assignmentId: value.id,
    validFromMs: value.validFrom.getTime(),
    maker: input.maker,
  });
  const artifact = prepared.artifact;
  const payload =
    prepared.version === 2
      ? encodeParticipantRoleAssignmentAuthorityV2(prepared.artifact)
      : encodeParticipantRoleAssignmentAuthority(prepared.artifact);
  const verified =
    prepared.version === 2
      ? input.verifySignedV2(
          prepared.artifact,
          input.signed.coseSign1,
          input.signed.signerKeyDigest,
        )
      : input.verifySigned(prepared.artifact, input.signed.coseSign1, input.signed.signerKeyDigest);
  const digest = createHash('sha256').update(payload).digest();
  if (
    canonicalAuthorizationDigest(
      projectParticipantRoleAssignment(artifact, prepared.scopeDigest),
    ) !== input.candidateDigest ||
    prepared.scopeDigest !== value.scopeDigest ||
    !input.signed.semanticCbor.equals(payload) ||
    !digest.equals(Buffer.from(prepared.scopeDigest.slice(7), 'hex')) ||
    !verified
  )
    throw denied();
  const rootRow = await client.query<{ mandate_id: string }>(
    'select mandate_id from control.participant_administration_root where participant_id=$1 and root_id=$2 and privacy_domain_id=$3',
    [value.participantId, artifact.rootId, artifact.privacyDomainId],
  );
  if (rootRow.rowCount !== 1 || !rootRow.rows[0]) throw denied();
  const confirmations = await readActiveBootstrapConfirmations(
    client,
    value.participantId,
    rootRow.rows[0].mandate_id,
  );
  const root = await assertParticipantAdministrationRoot(client, input.verifier, {
    participantId: value.participantId,
    mandateId: rootRow.rows[0].mandate_id,
    confirmations: confirmations.map((confirmation) => confirmation.digest),
  });
  const candidate = await client.query<{ subject_id: string }>(
    `select approval.subject_id from control.approval_request approval
      join control.mutation_candidate candidate on candidate.participant_id=approval.participant_id
       and candidate.privacy_domain_id=approval.privacy_domain_id and candidate.mutation_candidate_id=approval.subject_id
       and candidate.candidate_digest=approval.subject_digest and candidate.maker_principal_id=approval.maker_principal_id
      where approval.participant_id=$1 and approval.privacy_domain_id=$2 and approval.approval_request_id=$3
       and approval.maker_principal_id=$4 and approval.state='APPROVED' and candidate.state='APPROVED'
       and candidate.candidate_digest=$5 and candidate.resource_id=$6`,
    [
      value.participantId,
      artifact.privacyDomainId,
      input.approvalRequestId,
      input.maker.principalId,
      digestFromString(input.candidateDigest),
      value.id,
    ],
  );
  if (candidate.rowCount !== 1 || !candidate.rows[0]) throw denied();
  await client.query(
    `insert into control.authority_envelope(authority_envelope_id,participant_id,principal_id,maker_principal_id,checker_principal_id,
      authority_epoch,delegation_epoch,state,valid_from,valid_until,semantic_cbor,semantic_digest,cose_sign1,
      privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,
      last_mutation_operation_id,platform_context_id,platform_authority_epoch)
     values($1,$2,$3,$4,$5,$6,0,'ACTIVE',$7,$8,$9,$10,$11,$12,$13,$14,$15,true,true,0,$16,$17,$18)`,
    [
      value.authorityEnvelopeId,
      value.participantId,
      value.principalId,
      input.maker.principalId,
      input.checkerPrincipalId,
      artifact.participantEpoch,
      value.validFrom,
      value.validUntil,
      payload,
      digest,
      input.signed.coseSign1,
      value.privacyDomainIds,
      value.actionIntentIds,
      value.resourceIds,
      value.riskClasses,
      input.operationId,
      root.platformContextId,
      root.platformAuthorityEpoch,
    ],
  );
  await assertGrantAdmission(client, value);
  const inserted = await client.query<AssignmentRow>(
    `insert into control.assignment(assignment_id,participant_id,principal_id,authority_envelope_id,role_id,delegation_epoch,scope_digest,valid_during,state,
      created_by_principal_id,privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,last_mutation_operation_id)
     values($1,$2,$3,$4,$5,0,$6,tstzrange($7,$8,'[)'),'ACTIVE',$9,$10,$11,$12,$13,true,true,0,$14)
     returning *,lower(valid_during) valid_from,upper(valid_during) valid_until`,
    [
      value.id,
      value.participantId,
      value.principalId,
      value.authorityEnvelopeId,
      value.roleId,
      digest,
      value.validFrom,
      value.validUntil,
      input.maker.principalId,
      value.privacyDomainIds,
      value.actionIntentIds,
      value.resourceIds,
      value.riskClasses,
      input.operationId,
    ],
  );
  if (inserted.rowCount !== 1 || !inserted.rows[0]) throw denied();
  await client.query(
    `insert into control.participant_role_assignment_authority(envelope_id,participant_id,privacy_domain_id,assignment_id,root_id,membership_id,candidate_id,operation_id,document)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [
      artifact.envelopeId,
      artifact.participantId,
      artifact.privacyDomainId,
      artifact.assignmentId,
      artifact.rootId,
      artifact.principalId,
      candidate.rows[0].subject_id,
      input.operationId,
      prepared.version === 2 ? { ...artifact, schemaVersion: 2 } : artifact,
    ],
  );
  return assignmentFromRow(inserted.rows[0]);
}

function digestFromString(value: string): Buffer {
  if (!/^sha256:[0-9a-f]{64}$/u.test(value))
    throw new ParticipantKernelError(onboardingErrors.unavailableAuthority);
  return Buffer.from(value.slice(7), 'hex');
}
