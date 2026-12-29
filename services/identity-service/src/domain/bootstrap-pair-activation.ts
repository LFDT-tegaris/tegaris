import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { encodeIdentityAuthContextAssertionPayload } from '@openpc/security-kernel';
import { canonicalAuthorizationDigestBytes } from '../contracts/authorization.js';
import { assertGrantAdmission } from '../../../participant-service/src/domain/grant-admission.js';
import type { Assignment } from '../../../participant-service/src/domain/authority-kernel.js';
import { IdentityKernelError } from './identity-errors.js';
import { createBootstrapAdministrationRoot } from './bootstrap-pair-root.js';
import { identityActorKeyDigest } from './identity-runtime-authorization.js';
import { localOperationId } from './local-operation-id.js';
import {
  readConfirmedAdministrators,
  type ConfirmedAdministrator,
} from './bootstrap-pair-proofs.js';
import {
  encodeInitialParticipantAuthority,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';
import type { BootstrapCustodyRow } from './bootstrap-invitation.js';
import type { IdentityRuntimeEvidenceSigner } from './identity-kernel.js';

const denied = () => new IdentityKernelError('PC-AUTH-0002');
const digest = (value: Buffer) => createHash('sha256').update(value).digest();
const bytes = (value: string) => Buffer.from(value.slice(7), 'hex');
const evidenceDigest = (purpose: string, value: unknown) =>
  canonicalAuthorizationDigestBytes({ purpose: `pc.identity.first-admin.${purpose}.v1`, value });

/** Both confirmations and both grants commit in the caller's locked transaction. */
export async function activateInitialAdministratorPair(
  client: PoolClient,
  input: {
    custody: BootstrapCustodyRow;
    invitationId: string;
    operationId: string;
    origin: string;
    signer: IdentityRuntimeEvidenceSigner;
    finalProofDigest: string;
    finalCredentialPublicKeyDigest: Buffer;
  },
) {
  const { custody, signer } = input;
  const secondNominee = custody.candidate.secondAdministrator;
  const source = custody.issuance_authority;
  if (
    !secondNominee ||
    source.version !== 2 ||
    !source.platformContext ||
    !source.provisioningPolicyDigest ||
    !source.provisioningPolicyValidUntilMs ||
    !source.administratorClass ||
    !source.administrationModel ||
    !signer.signInitialParticipantAuthority ||
    !signer.verifyInitialParticipantAuthority
  )
    throw denied();
  const pair = await readConfirmedAdministrators(client, custody, input.origin, signer);
  const final = pair.find((member) => member.invitationId === input.invitationId);
  if (!final || final.membershipId !== custody.candidate_membership_id) throw denied();
  const now = (await client.query<{ now: Date }>('select clock_timestamp() now')).rows[0]!.now;
  if (now.getTime() >= source.provisioningPolicyValidUntilMs) throw denied();
  await createBootstrapAdministrationRoot(client, custody, pair, signer, now);
  const participantEpoch = String(BigInt(custody.participant_epoch) + 1n);
  const until = new Date(source.provisioningPolicyValidUntilMs);
  const scope = initialParticipantAdministrationScope(custody.participant_id);
  const role = await client.query(
    `select 1 from control.authority_role where participant_id=$1 and authority_role_id=$2 and bootstrap_mandate_id=$3
      and state='ACTIVE' and action_intent_ids=$4::text[] for share`,
    [
      custody.participant_id,
      custody.candidate.roleId,
      custody.mandate_id,
      custody.candidate.actionIntentIds,
    ],
  );
  if (role.rowCount !== 1) throw denied();
  for (const member of pair) {
    const updated = await client.query(
      `update control.principal set state='ACTIVE',authority_epoch=authority_epoch+1,row_version=row_version+1,updated_at=clock_timestamp()
       where participant_id=$1 and principal_id=$2 and state='PROVISIONED' and authority_epoch=$3`,
      [custody.participant_id, member.membershipId, String(BigInt(member.principalEpoch) - 1n)],
    );
    if (updated.rowCount !== 1) throw denied();
  }
  const participant = await client.query(
    `update control.participant set state='ACTIVE',authority_epoch=authority_epoch+1,row_version=row_version+1,updated_at=clock_timestamp()
     where participant_id=$1 and state='PROVISIONING' and authority_epoch=$2`,
    [custody.participant_id, custody.participant_epoch],
  );
  const privacy = await client.query(
    `update control.privacy_domain set state='ACTIVE',row_version=row_version+1,updated_at=clock_timestamp()
     where participant_id=$1 and privacy_domain_id=$2 and state='PROVISIONING'`,
    [custody.participant_id, custody.candidate.privacyDomainId],
  );
  if (participant.rowCount !== 1 || privacy.rowCount !== 1) throw denied();
  for (const [index, member] of pair.entries()) {
    const nominee = index === 0 ? custody.candidate : secondNominee;
    const grant = {
      participantId: custody.participant_id,
      privacyDomainId: custody.candidate.privacyDomainId,
      principalId: member.membershipId,
      mandateId: custody.mandate_id,
      candidateDigest: `sha256:${custody.candidate_digest.toString('hex')}`,
      provisioningPolicyDigest: source.provisioningPolicyDigest,
      administratorClass: source.administratorClass,
      administrationModel: source.administrationModel,
      envelopeId: nominee.authorityEnvelopeId,
      assignmentId: nominee.assignmentId,
      roleId: custody.candidate.roleId,
      actionIntentIds: custody.candidate.actionIntentIds,
      resourceScope: scope,
      confirmationDigests: [pair[0].confirmationDigest, pair[1].confirmationDigest] as [
        string,
        string,
      ],
      validFromMs: now.getTime(),
      validUntilMs: until.getTime(),
      platformContextId: source.platformContext.platformContextId,
      platformAuthorityEpoch: source.platformContext.platformAuthorityEpoch,
      participantEpoch,
      principalEpoch: member.principalEpoch,
    };
    const payload = encodeInitialParticipantAuthority(grant);
    const signed = await signer.signInitialParticipantAuthority(payload);
    if (
      !signed.evidenceCbor.equals(payload) ||
      !signed.evidenceDigest.equals(digest(payload)) ||
      !(await signer.verifyInitialParticipantAuthority(payload, signed.coseSign1))
    )
      throw denied();
    await client.query(
      `insert into control.authority_envelope(authority_envelope_id,participant_id,principal_id,maker_principal_id,checker_principal_id,
       bootstrap_mandate_id,bootstrap_platform_participant_id,authority_epoch,delegation_epoch,state,valid_from,valid_until,semantic_cbor,semantic_digest,cose_sign1,
       privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,last_mutation_operation_id,
       platform_context_id,platform_authority_epoch)
       values($1,$2,$3,$4,$5,$6,$7,$8,0,'ACTIVE',$9,$10,$11,$12,$13,$14,$15,$16,$17,true,true,0,$18,$19,$20)`,
      [
        grant.envelopeId,
        grant.participantId,
        grant.principalId,
        custody.maker_principal_id,
        custody.checker_principal_id,
        grant.mandateId,
        custody.platform_participant_id,
        grant.participantEpoch,
        now,
        until,
        payload,
        signed.evidenceDigest,
        signed.coseSign1,
        [grant.privacyDomainId],
        grant.actionIntentIds,
        [scope],
        ['HIGH', 'LOW', 'STANDARD'],
        input.operationId,
        grant.platformContextId,
        grant.platformAuthorityEpoch,
      ],
    );
    const assignment: Assignment = {
      id: grant.assignmentId,
      participantId: grant.participantId,
      principalId: grant.principalId,
      authorityEnvelopeId: grant.envelopeId,
      roleId: `urn:openpc:role:${grant.roleId}`,
      state: 'ACTIVE',
      delegationEpoch: '0',
      scopeDigest: `sha256:${signed.evidenceDigest.toString('hex')}`,
      privacyDomainIds: [grant.privacyDomainId],
      actionIntentIds: grant.actionIntentIds,
      resourceIds: [scope],
      riskClasses: ['HIGH', 'LOW', 'STANDARD'],
      makerCheckerRequired: true,
      stepUpRequired: true,
      onwardDelegationDepth: 0,
      validFrom: now,
      validUntil: until,
    };
    await assertGrantAdmission(client, assignment);
    await client.query(
      `insert into control.assignment(assignment_id,participant_id,principal_id,authority_envelope_id,role_id,delegation_epoch,scope_digest,valid_during,state,
       created_by_principal_id,bootstrap_mandate_id,bootstrap_platform_participant_id,privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,
       maker_checker_required,step_up_required,onward_delegation_depth,last_mutation_operation_id)
       values($1,$2,$3,$4,$5,0,$6,tstzrange($7,$8,'[)'),'ACTIVE',$9,$10,$11,$12,$13,$14,$15,true,true,0,$16)`,
      [
        grant.assignmentId,
        grant.participantId,
        grant.principalId,
        grant.envelopeId,
        assignment.roleId,
        signed.evidenceDigest,
        now,
        until,
        custody.maker_principal_id,
        grant.mandateId,
        custody.platform_participant_id,
        [grant.privacyDomainId],
        grant.actionIntentIds,
        [scope],
        ['HIGH', 'LOW', 'STANDARD'],
        input.operationId,
      ],
    );
  }
  const result = acceptanceResult(custody, final, input.operationId, participantEpoch, now);
  const evidence = encodeIdentityAuthContextAssertionPayload({
    assertionId: input.operationId,
    actorKind: 0,
    actorKeyDigest: identityActorKeyDigest(custody.participant_id, final.membershipId),
    participantContextDigest: evidenceDigest('context', [
      custody.participant_id,
      custody.participant_epoch,
      custody.custody_generation,
    ]),
    audienceDigest: evidenceDigest('acceptance', [final.intentDigest, result]),
    senderBindingKind: 1,
    senderCredentialBindingDigest: evidenceDigest('credential', [
      final.credentialId,
      `sha256:${input.finalCredentialPublicKeyDigest.toString('hex')}`,
      input.finalProofDigest,
    ]),
    assuranceProfileDigest: evidenceDigest('assurance', [
      'verified-oidc-email',
      'two-webauthn-confirmations',
      'independent-platform-approval',
      'atomic-pair-handoff',
    ]),
    authorityVectorDigest: evidenceDigest('custody', [
      custody.mandate_id,
      custody.issuance_authority,
      custody.candidate_digest.toString('hex'),
    ]),
    authenticationEvidenceDigest: evidenceDigest('proof', input.finalProofDigest),
    issuedAtNs: BigInt(now.getTime()) * 1_000_000n,
    expiresAtNs: BigInt(Math.min(now.getTime() + 60000, custody.expires_at.getTime())) * 1_000_000n,
  });
  const signedEvidence = await signer.signCanonicalAssertion(evidence);
  if (
    !signedEvidence.evidenceCbor.equals(evidence) ||
    !signedEvidence.evidenceDigest.equals(digest(evidence)) ||
    !(await signer.verifyCanonicalAssertion(evidence, signedEvidence.coseSign1))
  )
    throw denied();
  await client.query(
    `insert into control.mutation_evidence(participant_id,privacy_domain_id,operation_id,principal_id,action_intent_id,catalog_operation_id,
     aggregate_type,aggregate_id,aggregate_version,candidate_digest,bound_participant_epoch,bound_principal_epoch,evidence_role,evidence_format,
     evidence_cbor,evidence_digest,cose_sign1,mfa_challenge_id,signer_credential_id,webauthn_assertion_binding_digest)
     values($1,$2,$3,$4,'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1','ID-OP-PARTICIPANT-FIRST-ADMIN-ACCEPT','participant',$1,$5,$6,$5,$7,
      'AUTHORIZATION_INPUT','IDENTITY_RUNTIME_ASSERTION_3002_2_13',$8,$9,$10,$11,$12,$13)`,
    [
      custody.participant_id,
      custody.candidate.privacyDomainId,
      input.operationId,
      final.membershipId,
      custody.participant_epoch,
      bytes(final.intentDigest),
      String(BigInt(final.principalEpoch) - 1n),
      evidence,
      signedEvidence.evidenceDigest,
      signedEvidence.coseSign1,
      final.challengeId,
      final.credentialId,
      bytes(input.finalProofDigest),
    ],
  );
  const sequence = (
    await client.query<{ last_sequence: string }>(
      `insert into control.outbox_aggregate_head(participant_id,aggregate_type,aggregate_id,last_sequence) values($1,'participant',$1,1)
     on conflict(participant_id,aggregate_type,aggregate_id) do update set last_sequence=control.outbox_aggregate_head.last_sequence+1 returning last_sequence::text`,
      [custody.participant_id],
    )
  ).rows[0]!.last_sequence;
  await client.query(
    `insert into control.outbox_event(participant_id,privacy_domain_id,aggregate_type,aggregate_id,aggregate_sequence,event_id,event_type,payload_cbor,payload_digest,cose_sign1,occurred_at)
     values($1,$2,'participant',$1,$3,$4,'openpc.identity.first-administrator.accepted.v1',$5,$6,$7,clock_timestamp())`,
    [
      custody.participant_id,
      custody.candidate.privacyDomainId,
      sequence,
      localOperationId(),
      evidence,
      signedEvidence.evidenceDigest,
      signedEvidence.coseSign1,
    ],
  );
  const closed = await client.query(
    `update control.participant_bootstrap_custody set state='ACCEPTED',accepted_membership_id=$3,accepted_operation_id=$4,
     accepted_intent_digest=$5,acceptance_result=$6,closed_at=$7,row_version=row_version+1 where participant_id=$1 and mandate_id=$2 and state='ACTIVE'`,
    [
      custody.participant_id,
      custody.mandate_id,
      final.membershipId,
      input.operationId,
      bytes(final.intentDigest),
      result,
      now,
    ],
  );
  if (closed.rowCount !== 1) throw denied();
  for (const member of pair) {
    const invitation = await client.query(
      `update control.participant_invitation set state='ACCEPTED',last_mutation_operation_id=$3,row_version=row_version+1,updated_at=clock_timestamp()
       where participant_id=$1 and invitation_id=$2 and state='PENDING'`,
      [custody.participant_id, member.invitationId, input.operationId],
    );
    const session = await client.query(
      `update control.session set state='REVOKED',revoked_at=clock_timestamp(),revoked_reason='initial-administrator-handoff',row_version=row_version+1
       where participant_id=$1 and principal_id=$2 and session_id=(select session_id from control.participant_bootstrap_invitee where participant_id=$1 and invitation_id=$3) and state='ACTIVE'`,
      [custody.participant_id, member.membershipId, member.invitationId],
    );
    const invitee = await client.query(
      `update control.participant_bootstrap_invitee set state='ACTIVE',row_version=row_version+1 where participant_id=$1 and invitation_id=$2 and state='READY'`,
      [custody.participant_id, member.invitationId],
    );
    if (invitation.rowCount !== 1 || session.rowCount !== 1 || invitee.rowCount !== 1)
      throw denied();
  }
  return result;
}

export function acceptanceResult(
  custody: BootstrapCustodyRow,
  member: ConfirmedAdministrator,
  operationId: string,
  participantEpoch: string,
  acceptedAt: Date,
) {
  const nominee =
    member.invitationId === custody.candidate.invitationId
      ? custody.candidate
      : custody.candidate.secondAdministrator;
  if (!nominee) throw denied();
  return {
    state: 'ACCEPTED' as const,
    participantId: custody.participant_id,
    invitationId: member.invitationId,
    mandateId: custody.mandate_id,
    membershipId: member.membershipId,
    membershipState: 'ACTIVE' as const,
    roleId: custody.candidate.roleId,
    assignmentId: nominee.assignmentId,
    participantEpoch,
    platformBootstrapAuthority: 'CLOSED' as const,
    operationId,
    acceptedAt: acceptedAt.toISOString(),
  };
}
