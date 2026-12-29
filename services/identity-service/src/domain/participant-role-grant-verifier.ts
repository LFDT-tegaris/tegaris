import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';
import { decodeIdentityAuthContextAssertionPayload } from '@openpc/security-kernel';
import { z } from 'zod';

import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { invitationCandidateSchema } from '../contracts/invitation-operations.js';
import { IdentityKernelError } from './identity-errors.js';
import { identityActorKeyDigest } from './identity-runtime-authorization.js';
import {
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';
import {
  readInvitationRoleSnapshot,
  requireInvitationRoleSnapshot,
} from './participant-role-snapshot.js';
import { readActiveBootstrapConfirmations } from './participant-bootstrap-confirmations.js';
import { assertParticipantAdministrationRoot } from './participant-administration-root-verifier.js';
import {
  encodeParticipantRoleGrant,
  participantRoleGrantSchema,
} from './participant-role-grant.js';
import {
  encodeParticipantInvitationRoleGrantV2,
  participantInvitationRoleGrantV2Schema,
} from './participant-invitation-role-grant-v2.js';
import type { InitialParticipantGrantVerifier } from './initial-participant-authority-verifier.js';

/** Validate the complete signed user grant; the root alone never authorizes a user. */
export async function verifyCurrentParticipantRoleGrant(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  input: { participantId: string; principalId: string; envelopeId: string; assignmentId: string },
): Promise<void> {
  const denied = () => new IdentityKernelError(onboardingErrors.invalidAuthentication);
  const rows = await client.query<{
    document: unknown;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    candidate_document: unknown;
    candidate_digest: Buffer;
    approval_id: string;
    mandate_id: string;
    invitation_id: string;
    acceptance_operation_id: string;
    acceptance_evidence: Buffer;
    acceptance_digest: Buffer;
    acceptance_signature: Buffer;
    acceptance_result: unknown;
    role_id: string;
    assignment_digest: Buffer;
    envelope_actions: string[];
    assignment_actions: string[];
    envelope_privacy: string[];
    assignment_privacy: string[];
    envelope_resources: string[];
    assignment_resources: string[];
    envelope_runtime: string[];
    assignment_runtime: string[];
    envelope_risks: string[];
    assignment_risks: string[];
    envelope_epoch: string;
    participant_epoch: string;
    principal_epoch: string;
    envelope_from: Date;
    envelope_until: Date;
    assignment_from: Date;
    assignment_until: Date;
    envelope_maker_checker: boolean;
    assignment_maker_checker: boolean;
    envelope_step_up: boolean;
    assignment_step_up: boolean;
    envelope_depth: number;
    assignment_depth: number;
  }>(
    `select grant_record.document,envelope.semantic_cbor,envelope.semantic_digest,envelope.cose_sign1,
      candidate.candidate_document,candidate.candidate_digest,approval.approval_request_id::text approval_id,
      root.mandate_id,invitation.invitation_id::text invitation_id,acceptance.operation_id::text acceptance_operation_id,
      acceptance.evidence_cbor acceptance_evidence,acceptance.evidence_digest acceptance_digest,
      acceptance.cose_sign1 acceptance_signature,acceptance.result acceptance_result,
      assignment.role_id,assignment.scope_digest assignment_digest,
      envelope.action_intent_ids envelope_actions,assignment.action_intent_ids assignment_actions,
      envelope.privacy_domain_ids envelope_privacy,assignment.privacy_domain_ids assignment_privacy,
      envelope.resource_ids envelope_resources,assignment.resource_ids assignment_resources,
      envelope.runtime_capability_ids envelope_runtime,assignment.runtime_capability_ids assignment_runtime,
      envelope.risk_classes envelope_risks,assignment.risk_classes assignment_risks,
      envelope.authority_epoch::text envelope_epoch,participant.authority_epoch::text participant_epoch,
      principal.authority_epoch::text principal_epoch,envelope.valid_from envelope_from,envelope.valid_until envelope_until,
      lower(assignment.valid_during) assignment_from,upper(assignment.valid_during) assignment_until,
      envelope.maker_checker_required envelope_maker_checker,assignment.maker_checker_required assignment_maker_checker,
      envelope.step_up_required envelope_step_up,assignment.step_up_required assignment_step_up,
      envelope.onward_delegation_depth envelope_depth,assignment.onward_delegation_depth assignment_depth
     from control.participant_role_grant grant_record
     join control.authority_envelope envelope on envelope.participant_id=grant_record.participant_id
      and envelope.authority_envelope_id=grant_record.envelope_id and envelope.principal_id=grant_record.membership_id
      and envelope.state='ACTIVE' and envelope.representation='LEGACY' and envelope.bootstrap_mandate_id is null
     join control.assignment assignment on assignment.participant_id=grant_record.participant_id
      and assignment.assignment_id=grant_record.assignment_id and assignment.authority_envelope_id=envelope.authority_envelope_id
      and assignment.principal_id=grant_record.membership_id and assignment.state='ACTIVE'
     join control.participant participant on participant.participant_id=grant_record.participant_id and participant.state='ACTIVE'
     join control.principal principal on principal.participant_id=grant_record.participant_id
      and principal.principal_id=grant_record.membership_id and principal.state='ACTIVE'
     join control.participant_administration_root root on root.participant_id=grant_record.participant_id and root.root_id=grant_record.root_id
     join control.participant_invitation invitation on invitation.participant_id=grant_record.participant_id
      and invitation.privacy_domain_id=grant_record.privacy_domain_id and invitation.invitation_id=grant_record.invitation_id
      and invitation.state='ACCEPTED' and invitation.bootstrap_mandate_id is null
     join control.participant_invitation_acceptance acceptance on acceptance.participant_id=invitation.participant_id
      and acceptance.invitation_id=invitation.invitation_id and acceptance.membership_id=grant_record.membership_id
      and acceptance.operation_id=envelope.last_mutation_operation_id and acceptance.operation_id=assignment.last_mutation_operation_id
     join control.participant_invitation_token token on token.participant_id=invitation.participant_id
      and token.invitation_id=invitation.invitation_id and token.token_version=acceptance.token_version
     join control.mutation_candidate candidate on candidate.participant_id=invitation.participant_id
      and candidate.privacy_domain_id=invitation.privacy_domain_id and candidate.consumed_operation_id=token.operation_id
      and candidate.state='CONSUMED'
     join control.approval_request approval on approval.participant_id=candidate.participant_id
      and approval.privacy_domain_id=candidate.privacy_domain_id and approval.subject_id=candidate.mutation_candidate_id
      and approval.subject_digest=candidate.candidate_digest and approval.subject_type='CONFIGURATION_CANDIDATE'
      and approval.state='APPROVED' and approval.maker_principal_id=candidate.maker_principal_id
     join control.approval_decision_record decision on decision.participant_id=approval.participant_id
      and decision.privacy_domain_id=approval.privacy_domain_id and decision.approval_request_id=approval.approval_request_id
      and decision.decision='APPROVE' and decision.candidate_digest=candidate.candidate_digest
      and decision.approver_principal_id<>approval.maker_principal_id
      and envelope.maker_principal_id=approval.maker_principal_id
      and envelope.checker_principal_id=decision.approver_principal_id
     where grant_record.participant_id=$1 and grant_record.membership_id=$2
      and grant_record.envelope_id=$3 and grant_record.assignment_id=$4`,
    [input.participantId, input.principalId, input.envelopeId, input.assignmentId],
  );
  if (rows.rowCount !== 1 || !rows.rows[0]) throw denied();
  const row = rows.rows[0];
  const versioned = z
    .object({ schemaVersion: z.literal(2) })
    .passthrough()
    .safeParse(row.document);
  const v2 = versioned.success
    ? participantInvitationRoleGrantV2Schema.safeParse(
        Object.fromEntries(
          Object.entries(versioned.data).filter(([key]) => key !== 'schemaVersion'),
        ),
      )
    : undefined;
  const legacy = versioned.success ? undefined : participantRoleGrantSchema.safeParse(row.document);
  if (!v2?.success && !legacy?.success) throw denied();
  const grant = v2?.success ? v2.data : legacy!.data!;
  const candidate = invitationCandidateSchema.parse(row.candidate_document);
  const snapshot = requireInvitationRoleSnapshot(candidate);
  const current = await readInvitationRoleSnapshot(
    client,
    input.participantId,
    grant.privacyDomainId,
    grant.roleId,
  );
  const confirmations = await readActiveBootstrapConfirmations(
    client,
    input.participantId,
    row.mandate_id,
  );
  const root = await assertParticipantAdministrationRoot(client, verifier, {
    participantId: input.participantId,
    mandateId: row.mandate_id,
    confirmations: confirmations.map((entry) => entry.digest),
  });
  const encoded = v2?.success
    ? encodeParticipantInvitationRoleGrantV2(v2.data)
    : encodeParticipantRoleGrant(grant);
  const verified = v2?.success
    ? await verifier.verifyParticipantInvitationRoleGrantV2?.(v2.data, row.cose_sign1)
    : await verifier.verifyParticipantRoleGrant(grant, row.cose_sign1);
  const proof = decodeIdentityAuthContextAssertionPayload(row.acceptance_evidence);
  const result = z
    .object({
      state: z.literal('ACCEPTED'),
      participantId: z.uuid(),
      privacyDomainId: z.uuid(),
      invitationId: z.uuid(),
      membershipId: z.uuid(),
      operationId: z.uuid(),
      roleIntent: z.object({ roleId: z.string(), authorityGranted: z.literal(true) }),
    })
    .safeParse(row.acceptance_result);
  const scope = initialParticipantAdministrationScope(input.participantId);
  if (
    grant.participantId !== input.participantId ||
    grant.principalId !== input.principalId ||
    grant.envelopeId !== input.envelopeId ||
    grant.assignmentId !== input.assignmentId ||
    grant.invitationId !== row.invitation_id ||
    grant.approvalRequestId !== row.approval_id ||
    grant.candidateDigest !== `sha256:${row.candidate_digest.toString('hex')}` ||
    grant.roleId !== snapshot.roleId ||
    grant.roleRevision !== snapshot.roleRevision ||
    grant.rootId !== root.rootId ||
    grant.rootId !== snapshot.administrationRootId ||
    grant.rootDigest !== snapshot.administrationRootDigest ||
    grant.privacyDomainId !== snapshot.privacyDomainId ||
    grant.validUntilMs !== root.validUntilMs ||
    grant.validUntilMs !== Date.parse(snapshot.validUntil) ||
    grant.validFromMs < root.validFromMs ||
    grant.validFromMs > Date.now() ||
    grant.validUntilMs <= Date.now() ||
    grant.participantEpoch !== row.participant_epoch ||
    grant.principalEpoch !== row.principal_epoch ||
    row.envelope_epoch !== grant.participantEpoch ||
    row.role_id !== `urn:openpc:role:${grant.roleId}` ||
    !isDeepStrictEqual(snapshot, current) ||
    !isDeepStrictEqual(grant.actionIntentIds, snapshot.actionIntentIds) ||
    (v2?.success
      ? !isDeepStrictEqual(v2.data.permissionOperationIds, snapshot.permissionOperationIds)
      : snapshot.permissionOperationIds !== undefined) ||
    !isDeepStrictEqual(row.envelope_actions, grant.actionIntentIds) ||
    !isDeepStrictEqual(row.assignment_actions, grant.actionIntentIds) ||
    !isDeepStrictEqual(row.envelope_privacy, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(row.assignment_privacy, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(row.envelope_resources, [scope]) ||
    !isDeepStrictEqual(row.assignment_resources, [scope]) ||
    !isDeepStrictEqual(row.envelope_risks, initialParticipantAdministrationRiskClasses) ||
    !isDeepStrictEqual(row.assignment_risks, initialParticipantAdministrationRiskClasses) ||
    row.envelope_runtime.length ||
    row.assignment_runtime.length ||
    row.envelope_depth !== 0 ||
    row.assignment_depth !== 0 ||
    !row.envelope_maker_checker ||
    !row.assignment_maker_checker ||
    !row.envelope_step_up ||
    !row.assignment_step_up ||
    row.envelope_from.getTime() !== grant.validFromMs ||
    row.assignment_from.getTime() !== grant.validFromMs ||
    row.envelope_until?.getTime() !== grant.validUntilMs ||
    row.assignment_until?.getTime() !== grant.validUntilMs ||
    !row.semantic_cbor.equals(encoded) ||
    !row.semantic_digest.equals(createHash('sha256').update(encoded).digest()) ||
    !row.assignment_digest.equals(row.semantic_digest) ||
    !verified ||
    !row.acceptance_digest.equals(createHash('sha256').update(row.acceptance_evidence).digest()) ||
    !(await verifier.verifyCanonicalAssertion(row.acceptance_evidence, row.acceptance_signature)) ||
    proof.assertionId !== row.acceptance_operation_id ||
    proof.actorKind !== 0 ||
    !proof.actorKeyDigest.equals(identityActorKeyDigest(input.participantId, input.principalId)) ||
    !result.success ||
    result.data.roleIntent.roleId !== grant.roleId ||
    result.data.participantId !== grant.participantId ||
    result.data.privacyDomainId !== grant.privacyDomainId ||
    result.data.invitationId !== grant.invitationId ||
    result.data.membershipId !== grant.principalId ||
    result.data.operationId !== row.acceptance_operation_id
  )
    throw denied();
}
