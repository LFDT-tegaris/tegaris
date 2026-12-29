import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';
import { firstAdministratorProposal } from '../../../participant-service/src/contracts/first-administrator.js';
import { IdentityKernelError } from './identity-errors.js';
import { assertParticipantAdministrationRoot } from './participant-administration-root-verifier.js';
import { readActiveBootstrapConfirmations } from './participant-bootstrap-confirmations.js';
import {
  decodeInitialParticipantAuthority,
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';
import type { ParticipantAdministrationRoot } from './participant-administration-root.js';
import type { ParticipantRoleGrant } from './participant-role-grant.js';
import { verifyCurrentParticipantRoleGrant } from './participant-role-grant-verifier.js';
import { verifyCurrentParticipantRoleAssignment } from './participant-role-assignment-verifier.js';
import type { ParticipantRoleAssignmentAuthority } from './participant-role-assignment-authority.js';
import type { ParticipantInvitationRoleGrantV2 } from './participant-invitation-role-grant-v2.js';
import type { ParticipantRoleAssignmentAuthorityV2 } from './participant-role-assignment-authority-v2.js';
import type { BootstrapIssuanceAuthority } from './bootstrap-authority.js';

const denied = () => new IdentityKernelError('PC-AUTH-0002');

export interface InitialParticipantGrantVerifier {
  verifyInitialParticipantAuthority(payload: Buffer, signature: Buffer): Promise<boolean>;
  verifyParticipantAdministrationRoot(
    value: ParticipantAdministrationRoot,
    signature: Buffer,
  ): Promise<boolean>;
  verifyParticipantRoleGrant(value: ParticipantRoleGrant, signature: Buffer): Promise<boolean>;
  verifyParticipantInvitationRoleGrantV2?(
    value: ParticipantInvitationRoleGrantV2,
    signature: Buffer,
  ): Promise<boolean>;
  verifyParticipantRoleAssignmentAuthority?(
    value: ParticipantRoleAssignmentAuthority,
    signature: Buffer,
  ): Promise<boolean>;
  verifyParticipantRoleAssignmentAuthorityV2?(
    value: ParticipantRoleAssignmentAuthorityV2,
    signature: Buffer,
  ): Promise<boolean>;
  verifyCanonicalAssertion(payload: Buffer, signature: Buffer): Promise<boolean>;
}

/** Recheck a bootstrap grant's signed authority and its exact database projection on use. */
export async function verifyCurrentInitialParticipantAuthority(
  client: PoolClient,
  kernel: InitialParticipantGrantVerifier,
  input: { participantId: string; principalId: string; envelopeId: string; assignmentId: string },
): Promise<void> {
  const selected = await client.query<{
    bootstrap_mandate_id: string | null;
    principal_id: string;
    representation: string;
    platform_context_id: string | null;
    platform_authority_epoch: string | null;
    authority_epoch: string;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    privacy_domain_ids: string[];
    action_intent_ids: string[];
    resource_ids: string[];
    runtime_capability_ids: string[];
    risk_classes: string[];
    maker_checker_required: boolean;
    step_up_required: boolean;
    onward_delegation_depth: number;
    valid_from: Date;
    valid_until: Date | null;
    assignment_principal: string;
    assignment_role: string | null;
    assignment_digest: Buffer;
    assignment_privacy: string[];
    assignment_actions: string[];
    assignment_resources: string[];
    assignment_runtime: string[];
    assignment_risks: string[];
    assignment_maker_checker: boolean;
    assignment_step_up: boolean;
    assignment_depth: number;
    assignment_from: Date;
    assignment_until: Date | null;
    assignment_mandate: string | null;
    participant_epoch: string;
    principal_epoch: string;
  }>(
    `select e.bootstrap_mandate_id,e.principal_id,e.representation,e.platform_context_id,e.platform_authority_epoch::text,e.authority_epoch::text,
      e.semantic_cbor,e.semantic_digest,e.cose_sign1,e.privacy_domain_ids,e.action_intent_ids,e.resource_ids,e.runtime_capability_ids,
      e.risk_classes,e.maker_checker_required,e.step_up_required,e.onward_delegation_depth,e.valid_from,e.valid_until,
      a.principal_id assignment_principal,a.role_id assignment_role,a.scope_digest assignment_digest,a.privacy_domain_ids assignment_privacy,
      a.action_intent_ids assignment_actions,a.resource_ids assignment_resources,a.runtime_capability_ids assignment_runtime,a.risk_classes assignment_risks,
      a.maker_checker_required assignment_maker_checker,a.step_up_required assignment_step_up,a.onward_delegation_depth assignment_depth,
      lower(a.valid_during) assignment_from,upper(a.valid_during) assignment_until,a.bootstrap_mandate_id assignment_mandate,
      p.authority_epoch::text participant_epoch,principal.authority_epoch::text principal_epoch
     from control.authority_envelope e join control.assignment a on a.participant_id=e.participant_id and a.authority_envelope_id=e.authority_envelope_id
     join control.participant p on p.participant_id=e.participant_id join control.principal principal
      on principal.participant_id=a.participant_id and principal.principal_id=a.principal_id
     where e.participant_id=$1 and e.authority_envelope_id=$2 and a.assignment_id=$3`,
    [input.participantId, input.envelopeId, input.assignmentId],
  );
  if (selected.rowCount !== 1) throw denied();
  const row = selected.rows[0]!;
  const scope = initialParticipantAdministrationScope(input.participantId);
  const hasNamedScope =
    row.resource_ids.includes(scope) || row.assignment_resources.includes(scope);
  if (!row.bootstrap_mandate_id) {
    if (hasNamedScope) {
      const origin = await client.query<{ invitation: boolean; assignment: boolean }>(
        `select exists(select 1 from control.participant_role_grant where participant_id=$1 and envelope_id=$2) invitation,
          exists(select 1 from control.participant_role_assignment_authority where participant_id=$1 and envelope_id=$2) assignment`,
        [input.participantId, input.envelopeId],
      );
      const selectedOrigin = origin.rows[0];
      if (!selectedOrigin || selectedOrigin.invitation === selectedOrigin.assignment)
        throw denied();
      if (selectedOrigin.invitation) await verifyCurrentParticipantRoleGrant(client, kernel, input);
      else await verifyCurrentParticipantRoleAssignment(client, kernel, input);
    }
    return;
  }
  const custodyResult = await client.query<{
    candidate: unknown;
    candidate_digest: Buffer;
    issuance_authority: BootstrapIssuanceAuthority;
  }>(
    `select candidate,candidate_digest,issuance_authority from control.participant_bootstrap_custody
     where participant_id=$1 and mandate_id=$2 and state='ACCEPTED'`,
    [input.participantId, row.bootstrap_mandate_id],
  );
  if (custodyResult.rowCount !== 1) throw denied();
  const custody = custodyResult.rows[0]!;
  const candidate = firstAdministratorProposal.parse(custody.candidate);
  if (!candidate.secondAdministrator) {
    if (hasNamedScope) throw denied();
    return;
  }
  if (
    !row.bootstrap_mandate_id ||
    row.assignment_mandate !== row.bootstrap_mandate_id ||
    row.representation !== 'LEGACY' ||
    row.principal_id !== input.principalId ||
    row.assignment_principal !== input.principalId ||
    !row.semantic_digest.equals(createHash('sha256').update(row.semantic_cbor).digest()) ||
    !row.assignment_digest.equals(row.semantic_digest) ||
    !(await kernel.verifyInitialParticipantAuthority(row.semantic_cbor, row.cose_sign1))
  )
    throw denied();
  const grant = decodeInitialParticipantAuthority(row.semantic_cbor);
  const confirmations = await readActiveBootstrapConfirmations(
    client,
    input.participantId,
    row.bootstrap_mandate_id,
  );
  const confirmationDigests = confirmations.map((confirmation) => confirmation.digest);
  await assertParticipantAdministrationRoot(client, kernel, {
    participantId: input.participantId,
    mandateId: row.bootstrap_mandate_id,
    confirmations: confirmationDigests,
  });
  const actorIsFirst = confirmations[0]!.membershipId === input.principalId;
  const actorIsSecond = confirmations[1]!.membershipId === input.principalId;
  const nominee = actorIsFirst
    ? candidate
    : actorIsSecond
      ? candidate.secondAdministrator
      : undefined;
  if (
    !nominee ||
    grant.participantId !== input.participantId ||
    grant.principalId !== input.principalId ||
    grant.mandateId !== row.bootstrap_mandate_id ||
    grant.candidateDigest !== `sha256:${custody.candidate_digest.toString('hex')}` ||
    grant.provisioningPolicyDigest !== custody.issuance_authority.provisioningPolicyDigest ||
    grant.administratorClass !== custody.issuance_authority.administratorClass ||
    grant.administrationModel !== custody.issuance_authority.administrationModel ||
    grant.validUntilMs !== custody.issuance_authority.provisioningPolicyValidUntilMs ||
    grant.privacyDomainId !== candidate.privacyDomainId ||
    grant.roleId !== candidate.roleId ||
    grant.envelopeId !== input.envelopeId ||
    grant.envelopeId !== nominee.authorityEnvelopeId ||
    grant.assignmentId !== input.assignmentId ||
    grant.assignmentId !== nominee.assignmentId ||
    grant.platformContextId !== row.platform_context_id ||
    grant.platformAuthorityEpoch !== row.platform_authority_epoch ||
    grant.participantEpoch !== row.participant_epoch ||
    grant.principalEpoch !== row.principal_epoch ||
    row.authority_epoch !== grant.participantEpoch ||
    row.assignment_role !== `urn:openpc:role:${grant.roleId}` ||
    !isDeepStrictEqual(grant.confirmationDigests, confirmationDigests) ||
    !isDeepStrictEqual(grant.actionIntentIds, candidate.actionIntentIds) ||
    !isDeepStrictEqual(row.privacy_domain_ids, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(row.assignment_privacy, [grant.privacyDomainId]) ||
    !isDeepStrictEqual(row.action_intent_ids, grant.actionIntentIds) ||
    !isDeepStrictEqual(row.assignment_actions, grant.actionIntentIds) ||
    !isDeepStrictEqual(row.resource_ids, [scope]) ||
    !isDeepStrictEqual(row.assignment_resources, [scope]) ||
    !isDeepStrictEqual(row.risk_classes, initialParticipantAdministrationRiskClasses) ||
    !isDeepStrictEqual(row.assignment_risks, initialParticipantAdministrationRiskClasses) ||
    row.runtime_capability_ids.length !== 0 ||
    row.assignment_runtime.length !== 0 ||
    row.onward_delegation_depth !== 0 ||
    row.assignment_depth !== 0 ||
    !row.maker_checker_required ||
    !row.assignment_maker_checker ||
    !row.step_up_required ||
    !row.assignment_step_up ||
    row.valid_from.getTime() !== grant.validFromMs ||
    row.assignment_from.getTime() !== grant.validFromMs ||
    row.valid_until?.getTime() !== grant.validUntilMs ||
    row.assignment_until?.getTime() !== grant.validUntilMs
  )
    throw denied();
}
