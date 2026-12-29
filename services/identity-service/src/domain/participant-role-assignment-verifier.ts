import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';
import { z } from 'zod';

import {
  onboardingActions,
  onboardingErrors,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { assignmentCreateCandidate } from '../../../participant-service/src/contracts/assignment.js';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';
import type { InitialParticipantGrantVerifier } from './initial-participant-authority-verifier.js';
import { assertParticipantAdministrationRoot } from './participant-administration-root-verifier.js';
import { readActiveBootstrapConfirmations } from './participant-bootstrap-confirmations.js';
import { readParticipantRoleSnapshot } from './participant-role-snapshot.js';
import {
  encodeParticipantRoleAssignmentAuthority,
  participantRoleAssignmentAuthoritySchema,
} from './participant-role-assignment-authority.js';
import {
  encodeParticipantRoleAssignmentAuthorityV2,
  participantRoleAssignmentAuthorityV2Schema,
} from './participant-role-assignment-authority-v2.js';

/** Revalidate the exact signed authority and approved assignment on every use. */
export async function verifyCurrentParticipantRoleAssignment(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  input: { participantId: string; principalId: string; envelopeId: string; assignmentId: string },
): Promise<void> {
  const denied = () => new IdentityKernelError(onboardingErrors.invalidAuthentication);
  const result = await client.query<{
    document: unknown;
    candidate_document: unknown;
    candidate_digest: Buffer;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    assignment_digest: Buffer;
    mandate_id: string;
    role_id: string;
    participant_epoch: string;
    principal_epoch: string;
    envelope_epoch: string;
    platform_context_id: string;
    platform_authority_epoch: string;
    envelope_actions: string[];
    assignment_actions: string[];
    envelope_privacy: string[];
    assignment_privacy: string[];
    envelope_resources: string[];
    assignment_resources: string[];
    envelope_risks: string[];
    assignment_risks: string[];
    envelope_runtime: string[];
    assignment_runtime: string[];
    envelope_depth: number;
    assignment_depth: number;
    envelope_maker_checker: boolean;
    assignment_maker_checker: boolean;
    envelope_step_up: boolean;
    assignment_step_up: boolean;
    envelope_from: Date;
    envelope_until: Date;
    assignment_from: Date;
    assignment_until: Date;
  }>(
    `select grant_record.document,candidate.candidate_document,candidate.candidate_digest,
      envelope.semantic_cbor,envelope.semantic_digest,envelope.cose_sign1,assignment.scope_digest assignment_digest,
      root.mandate_id,assignment.role_id,participant.authority_epoch::text participant_epoch,
      principal.authority_epoch::text principal_epoch,envelope.authority_epoch::text envelope_epoch,
      envelope.platform_context_id,envelope.platform_authority_epoch::text,
      envelope.action_intent_ids envelope_actions,assignment.action_intent_ids assignment_actions,
      envelope.privacy_domain_ids envelope_privacy,assignment.privacy_domain_ids assignment_privacy,
      envelope.resource_ids envelope_resources,assignment.resource_ids assignment_resources,
      envelope.risk_classes envelope_risks,assignment.risk_classes assignment_risks,
      envelope.runtime_capability_ids envelope_runtime,assignment.runtime_capability_ids assignment_runtime,
      envelope.onward_delegation_depth envelope_depth,assignment.onward_delegation_depth assignment_depth,
      envelope.maker_checker_required envelope_maker_checker,assignment.maker_checker_required assignment_maker_checker,
      envelope.step_up_required envelope_step_up,assignment.step_up_required assignment_step_up,
      envelope.valid_from envelope_from,envelope.valid_until envelope_until,
      lower(assignment.valid_during) assignment_from,upper(assignment.valid_during) assignment_until
     from control.participant_role_assignment_authority grant_record
     join control.authority_envelope envelope on envelope.participant_id=grant_record.participant_id
      and envelope.authority_envelope_id=grant_record.envelope_id and envelope.principal_id=grant_record.membership_id
      and envelope.state='ACTIVE' and envelope.representation='LEGACY' and envelope.bootstrap_mandate_id is null
     join control.assignment assignment on assignment.participant_id=grant_record.participant_id
      and assignment.assignment_id=grant_record.assignment_id and assignment.authority_envelope_id=envelope.authority_envelope_id
      and assignment.principal_id=grant_record.membership_id and assignment.state='ACTIVE'
     join control.participant participant on participant.participant_id=grant_record.participant_id and participant.state='ACTIVE'
     join control.principal principal on principal.participant_id=grant_record.participant_id
      and principal.principal_id=grant_record.membership_id and principal.kind='USER' and principal.state='ACTIVE'
     join control.participant_administration_root root on root.participant_id=grant_record.participant_id and root.root_id=grant_record.root_id
     join control.mutation_candidate candidate on candidate.participant_id=grant_record.participant_id
      and candidate.privacy_domain_id=grant_record.privacy_domain_id and candidate.mutation_candidate_id=grant_record.candidate_id
      and candidate.consumed_operation_id=grant_record.operation_id and candidate.state='CONSUMED'
      and candidate.action_intent_id=$5 and candidate.catalog_operation_id=$6 and candidate.resource_id=grant_record.assignment_id
     join control.approval_request approval on approval.participant_id=candidate.participant_id
      and approval.privacy_domain_id=candidate.privacy_domain_id and approval.subject_id=candidate.mutation_candidate_id
      and approval.subject_digest=candidate.candidate_digest and approval.subject_type='CONFIGURATION_CANDIDATE'
      and approval.state='APPROVED' and approval.maker_principal_id=candidate.maker_principal_id
     join control.approval_decision_record decision on decision.participant_id=approval.participant_id
      and decision.privacy_domain_id=approval.privacy_domain_id and decision.approval_request_id=approval.approval_request_id
      and decision.decision='APPROVE' and decision.candidate_digest=candidate.candidate_digest
      and decision.approver_principal_id<>approval.maker_principal_id
      and envelope.maker_principal_id=approval.maker_principal_id and envelope.checker_principal_id=decision.approver_principal_id
     join control.mutation_evidence evidence on evidence.participant_id=grant_record.participant_id
      and evidence.privacy_domain_id=grant_record.privacy_domain_id and evidence.operation_id=grant_record.operation_id
      and evidence.principal_id=approval.maker_principal_id and evidence.checker_principal_id=decision.approver_principal_id
      and evidence.approval_request_id=approval.approval_request_id and evidence.candidate_digest=candidate.candidate_digest
      and evidence.action_intent_id=candidate.action_intent_id and evidence.catalog_operation_id=candidate.catalog_operation_id
      and evidence.aggregate_type='assignment' and evidence.aggregate_id=grant_record.assignment_id and evidence.mfa_challenge_id is not null
     join control.outbox_event event on event.participant_id=grant_record.participant_id
      and event.privacy_domain_id=grant_record.privacy_domain_id and event.aggregate_type='assignment'
      and event.aggregate_id=grant_record.assignment_id and event.event_type='openpc.assignment.mutation.committed.v1'
      and event.payload_cbor=evidence.evidence_cbor and event.payload_digest=evidence.evidence_digest and event.cose_sign1=evidence.cose_sign1
     where grant_record.participant_id=$1 and grant_record.membership_id=$2
      and grant_record.envelope_id=$3 and grant_record.assignment_id=$4
      and envelope.last_mutation_operation_id=grant_record.operation_id
      and assignment.last_mutation_operation_id=grant_record.operation_id`,
    [
      input.participantId,
      input.principalId,
      input.envelopeId,
      input.assignmentId,
      onboardingActions.createMember,
      onboardingOperations.createAssignment,
    ],
  );
  if (result.rowCount !== 1 || !result.rows[0]) throw denied();
  const row = result.rows[0];
  const versioned = z
    .object({ schemaVersion: z.literal(2) })
    .passthrough()
    .safeParse(row.document);
  const parsedV2 = versioned.success
    ? participantRoleAssignmentAuthorityV2Schema.safeParse(
        Object.fromEntries(
          Object.entries(versioned.data).filter(([key]) => key !== 'schemaVersion'),
        ),
      )
    : undefined;
  const parsedGrant = versioned.success
    ? undefined
    : participantRoleAssignmentAuthoritySchema.safeParse(row.document);
  const parsedCandidate = assignmentCreateCandidate.safeParse(row.candidate_document);
  if ((!parsedV2?.success && !parsedGrant?.success) || !parsedCandidate.success) throw denied();
  const grant = parsedV2?.success ? parsedV2.data : parsedGrant!.data!;
  const candidate = parsedCandidate.data;
  const role = await readParticipantRoleSnapshot(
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
  const encoded = parsedV2?.success
    ? encodeParticipantRoleAssignmentAuthorityV2(parsedV2.data)
    : encodeParticipantRoleAssignmentAuthority(grant);
  const verified = parsedV2?.success
    ? await verifier.verifyParticipantRoleAssignmentAuthorityV2?.(parsedV2.data, row.cose_sign1)
    : await verifier.verifyParticipantRoleAssignmentAuthority?.(grant, row.cose_sign1);
  const scope = initialParticipantAdministrationScope(input.participantId);
  const digest = `sha256:${row.semantic_digest.toString('hex')}`;
  if (
    grant.participantId !== input.participantId ||
    grant.principalId !== input.principalId ||
    grant.envelopeId !== input.envelopeId ||
    grant.assignmentId !== input.assignmentId ||
    grant.rootId !== root.rootId ||
    row.platform_context_id !== root.platformContextId ||
    row.platform_authority_epoch !== root.platformAuthorityEpoch ||
    grant.rootId !== role.administrationRootId ||
    grant.rootDigest !== role.administrationRootDigest ||
    grant.roleRevision !== role.roleRevision ||
    grant.privacyDomainId !== role.privacyDomainId ||
    !isDeepStrictEqual(grant.actionIntentIds, role.actionIntentIds) ||
    (parsedV2?.success
      ? !isDeepStrictEqual(parsedV2.data.permissionOperationIds, role.permissionOperationIds)
      : role.permissionOperationIds !== undefined) ||
    grant.validFromMs < root.validFromMs ||
    grant.validFromMs > Date.now() ||
    grant.validUntilMs !== root.validUntilMs ||
    grant.validUntilMs <= Date.now() ||
    grant.participantEpoch !== row.participant_epoch ||
    grant.principalEpoch !== row.principal_epoch ||
    row.envelope_epoch !== grant.participantEpoch ||
    row.role_id !== `urn:openpc:role:${grant.roleId}` ||
    candidate.roleId !== row.role_id ||
    candidate.participantId !== grant.participantId ||
    candidate.principalId !== grant.principalId ||
    candidate.authorityEnvelopeId !== grant.envelopeId ||
    candidate.assignmentId !== grant.assignmentId ||
    candidate.scopeDigest !== digest ||
    candidate.groupId !== undefined ||
    (candidate.capabilityIds?.length ?? 0) !== 0 ||
    canonicalAuthorizationDigest(row.candidate_document) !==
      `sha256:${row.candidate_digest.toString('hex')}` ||
    !isDeepStrictEqual(candidate.actionIntentIds, grant.actionIntentIds) ||
    !isDeepStrictEqual(candidate.privacyDomainIds, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(candidate.resourceIds, [scope]) ||
    !isDeepStrictEqual(candidate.riskClasses, initialParticipantAdministrationRiskClasses) ||
    candidate.onwardDelegationDepth !== 0 ||
    !candidate.makerCheckerRequired ||
    !candidate.stepUpRequired ||
    Date.parse(candidate.validFrom) !== grant.validFromMs ||
    Date.parse(candidate.validUntil) !== grant.validUntilMs ||
    !isDeepStrictEqual(row.envelope_actions, grant.actionIntentIds) ||
    !isDeepStrictEqual(row.assignment_actions, grant.actionIntentIds) ||
    !isDeepStrictEqual(row.envelope_privacy, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(row.assignment_privacy, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(row.envelope_resources, [scope]) ||
    !isDeepStrictEqual(row.assignment_resources, [scope]) ||
    !isDeepStrictEqual(row.envelope_risks, initialParticipantAdministrationRiskClasses) ||
    !isDeepStrictEqual(row.assignment_risks, initialParticipantAdministrationRiskClasses) ||
    row.envelope_runtime.length !== 0 ||
    row.assignment_runtime.length !== 0 ||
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
    !verified
  )
    throw denied();
}
