import { governedReceiptOperationIds } from './governed-receipt-inputs.js';
import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import {
  configurationMutationOperations,
  commandCommittedEventType,
  decodeAdmittedReceipt,
  encodeCommandCommitted,
  identityCredentialCoseContext,
  verifyCoseSign1Es256,
} from '@openpc/security-kernel';
import { canonicalAuthorizationDigestBytes } from '../contracts/authorization.js';
import { IdentityKernelError } from '../domain/identity-errors.js';
import type { StepUpRow } from '../domain/local-configuration-step-up.js';
import type { CommittedIdentityStepUpInput } from './identity-step-up-signer.js';
import { currentMutationCandidateSql } from './mutation-candidate-fence.js';
import type { IdentityRuntimeVerifier } from '../domain/identity-runtime-crypto.js';
import { authenticateHistoricalRuntimeStepUpEvidence } from './verified-step-up-evidence.js';

// Exact event semantics of the existing CIGL writers. Other legacy producers
// retain their original selector; signed profiles use their admitted receipt.
const legacyEvents: Readonly<Record<string, string>> = Object.freeze({
  'CFG-OP-CREATE-CIGL-ANALYSIS': 'openpc.cigl.analysis.created.v1',
  'CFG-OP-UPDATE-CIGL-ANALYSIS': 'openpc.cigl.analysis.observed.v1',
  'CFG-OP-REVIEW-CIGL-ANALYSIS': 'openpc.cigl.analysis.reviewed.v1',
  'CFG-OP-CREATE-CIGL-GRANT': 'openpc.cigl.grant.created.v1',
  'CFG-OP-UPDATE-CIGL-GRANT': 'openpc.cigl.grant.status.v1',
  'CFG-OP-CREATE-CIGL-SETTINGS': 'openpc.cigl.settings.staged.v1',
  'CFG-OP-ACTIVATE-CIGL-PROFILES': 'openpc.cigl.profile.activation-requested.v1',
});
export function supportsConfigurationCommittedStepUp(catalogOperationId: string): boolean {
  return (
    Object.hasOwn(legacyEvents, catalogOperationId) ||
    (catalogOperationId.startsWith('CFG-OP-') &&
      governedReceiptOperationIds.includes(catalogOperationId))
  );
}

export interface CommittedConfigurationStepUpInput extends CommittedIdentityStepUpInput {
  readonly operationId: string;
  readonly aggregateType: string;
}
interface CommittedRow extends StepUpRow {
  readonly verificationCandidateDigest: Buffer;
  readonly verificationOccurredAt: Date;
  readonly credentialPublicKey: Buffer;
  readonly credentialPublicKeyDigest: Buffer;
  readonly result: Record<string, unknown>;
  readonly resultDigest: Buffer;
  readonly resultRevision: string;
  readonly idempotencyRecordId: string;
  readonly actionDigest: Buffer;
  readonly authorizationEvidenceId: string;
  readonly verificationEvidenceId: string;
  readonly approvalEvidenceId: string;
}
interface EventRow {
  readonly eventId: string;
  readonly eventType: string;
  readonly payload: Buffer;
  readonly payloadDigest: Buffer;
  readonly coseSign1: Buffer | null;
  readonly assertionDigest: Buffer | null;
  readonly receiptId: string | null;
  readonly receipt: Buffer | null;
  readonly receiptDigest: Buffer | null;
}
function fail(): never {
  throw new IdentityKernelError('PC-IDENTITY-1005');
}
const hash = (bytes: Buffer): Buffer => createHash('sha256').update(bytes).digest();

/** Original C1 readback for an exact committed Configuration request. Current
 * authority and signatures remain the caller's mandatory independent fences. */
export async function selectCommittedConfigurationStepUp(
  client: PoolClient,
  input: CommittedConfigurationStepUpInput,
  lockCurrent = false,
): Promise<StepUpRow> {
  return retainedProof(await selectCommittedConfigurationRecord(client, input, lockCurrent));
}

/** Authenticate only the exact committed Configuration proof selected with live
 * assurance locks. Historical signature verification does not grant authority,
 * renew the original challenge or consume the current assurance challenge. */
export async function authenticateCommittedConfigurationStepUp(
  client: PoolClient,
  input: CommittedConfigurationStepUpInput,
  runtimeVerifier: IdentityRuntimeVerifier | undefined,
): Promise<StepUpRow> {
  const original = await selectCommittedConfigurationRecord(client, input, true);
  try {
    if (!hash(original.credentialPublicKey).equals(original.credentialPublicKeyDigest))
      throw new Error('credential key binding');
    if (
      !verifyCoseSign1Es256(
        original.credentialPublicKey,
        original.webauthnEvidenceCbor,
        original.webauthnCoseSign1,
        identityCredentialCoseContext,
      ) &&
      (!runtimeVerifier ||
        !(await runtimeVerifier.verifyCanonicalAssertion(
          original.webauthnEvidenceCbor,
          original.webauthnCoseSign1,
        )) ||
        !authenticateHistoricalRuntimeStepUpEvidence(
          {
            participantId: input.participantId,
            principalId: input.principalId,
            evidenceCbor: original.webauthnEvidenceCbor,
          },
          {
            candidate_digest: original.verificationCandidateDigest,
            session_id: original.webauthnSessionId,
            occurred_at: original.verificationOccurredAt,
          },
        ))
    )
      throw new Error('retained signature or historical binding');
  } catch {
    throw new IdentityKernelError('PC-AUTH-0005');
  }
  return retainedProof(original);
}

async function selectCommittedConfigurationRecord(
  client: PoolClient,
  input: CommittedConfigurationStepUpInput,
  lockCurrent: boolean,
): Promise<CommittedRow> {
  const contract = configurationMutationOperations.find(
    (entry) => entry.catalogOperationId === input.catalogOperationId,
  );
  if (
    !supportsConfigurationCommittedStepUp(input.catalogOperationId) ||
    !contract ||
    !contract.makerCheckerRequired ||
    !contract.stepUpRequired ||
    contract.actionIntentId !== input.actionIntentId ||
    contract.aggregateType !== input.aggregateType ||
    input.candidateDigest.length !== 32 ||
    input.evidenceDigest.length !== 32 ||
    !hash(input.evidenceCbor).equals(input.evidenceDigest)
  )
    fail();
  const records = await client.query<CommittedRow>(
    `select record.result_payload as result,record.result_digest as "resultDigest",
       record.result_aggregate_version::text as "resultRevision",
       record.idempotency_record_id as "idempotencyRecordId",action.semantic_digest as "actionDigest",
       business.mutation_evidence_id as "authorizationEvidenceId",
       decision.approval_decision_id as "approvalEvidenceId",
       verification.mutation_evidence_id as "verificationEvidenceId",
       challenge.mfa_challenge_id as "mfaChallengeId",challenge.session_id as "webauthnSessionId",
       verification.signer_credential_id as "webauthnSignerCredentialId",
       verification.webauthn_assertion_binding_digest as "webauthnAssertionBindingDigest",
       verification.evidence_cbor as "webauthnEvidenceCbor",verification.evidence_digest as "webauthnEvidenceDigest",
       verification.cose_sign1 as "webauthnCoseSign1",
       verification.candidate_digest as "verificationCandidateDigest",
       verification.occurred_at as "verificationOccurredAt",
       credential.public_key_spki_der as "credentialPublicKey",
       credential.public_key_digest as "credentialPublicKeyDigest"
     from control.idempotency_record record
     join control.action_intent action on action.action_intent_id=record.action_intent_id
       and action.maker_checker_required and action.step_up_required
     join control.mutation_candidate candidate on candidate.participant_id=record.participant_id
       and candidate.privacy_domain_id=record.privacy_domain_id and candidate.maker_principal_id=record.principal_id
       and candidate.action_intent_id=record.action_intent_id and candidate.catalog_operation_id=record.catalog_operation_id
       and candidate.idempotency_key=record.idempotency_key and candidate.state='CONSUMED'
       and candidate.consumed_operation_id=record.operation_id and candidate.resource_id=$8
       and candidate.candidate_digest=record.input_digest and candidate.expected_revision=record.expected_aggregate_version
       and candidate.maker_session_id=$4 and candidate.expires_at>clock_timestamp()
       and ${currentMutationCandidateSql('candidate')}
     join control.approval_request approved on approved.participant_id=candidate.participant_id
       and approved.privacy_domain_id=candidate.privacy_domain_id and approved.subject_id=candidate.mutation_candidate_id
       and approved.subject_type='CONFIGURATION_CANDIDATE' and approved.approval_request_id=$11
       and approved.action_intent_id=candidate.action_intent_id and approved.subject_digest=candidate.candidate_digest
       and approved.subject_version=candidate.expected_revision and approved.maker_principal_id=candidate.maker_principal_id
       and approved.state='APPROVED' and approved.expires_at>clock_timestamp()
     join control.approval_decision_record decision on decision.participant_id=approved.participant_id
       and decision.privacy_domain_id=approved.privacy_domain_id and decision.approval_request_id=approved.approval_request_id
       and decision.decision='APPROVE' and decision.approver_principal_id=$12
       and decision.approver_principal_id<>record.principal_id and decision.signer_credential_id=$13
       and decision.aggregate_version=candidate.expected_revision and decision.candidate_digest=record.input_digest
       and decision.evidence_cbor=$14 and sha256(decision.evidence_cbor)=$15 and decision.cose_sign1=$16
     join control.mutation_evidence business on business.participant_id=record.participant_id
       and business.privacy_domain_id=record.privacy_domain_id and business.operation_id=record.operation_id
       and business.principal_id=record.principal_id and business.action_intent_id=record.action_intent_id
       and business.catalog_operation_id=record.catalog_operation_id and business.aggregate_type=$17
       and business.aggregate_id=candidate.resource_id and business.aggregate_version=record.result_aggregate_version
       and business.candidate_digest=record.input_digest and business.approval_request_id=approved.approval_request_id
       and business.checker_principal_id=decision.approver_principal_id
       and business.evidence_cbor=decision.evidence_cbor and business.evidence_digest=$15 and business.cose_sign1=$16
       and business.webauthn_assertion_binding_digest=record.webauthn_assertion_binding_digest
     join control.mfa_challenge challenge on challenge.participant_id=business.participant_id
       and challenge.principal_id=business.principal_id and challenge.session_id=$4
       and challenge.mfa_challenge_id=business.mfa_challenge_id
       and challenge.action_intent_id=business.action_intent_id and challenge.resource_digest=business.candidate_digest
       and challenge.used_operation_id=record.operation_id and challenge.used_at is not null
       and challenge.consumed_at is not null and challenge.used_at<=business.occurred_at
     join control.mutation_evidence verification on verification.participant_id=challenge.participant_id
       and verification.privacy_domain_id=record.privacy_domain_id and verification.principal_id=challenge.principal_id
       and verification.mfa_challenge_id=challenge.mfa_challenge_id
       and verification.action_intent_id='ACT-IDENTITY_UPDATE_STEP_UP-V1'
       and verification.catalog_operation_id='ID-OP-WEBAUTHN-VERIFY'
       and verification.aggregate_type='webauthn-verification' and verification.aggregate_id=challenge.session_id
       and verification.webauthn_assertion_binding_digest=record.webauthn_assertion_binding_digest
       and verification.evidence_digest=sha256(verification.evidence_cbor)
       and verification.occurred_at>=challenge.consumed_at and verification.occurred_at<challenge.expires_at
       and verification.occurred_at<=challenge.used_at
     join control.idempotency_record verification_record on verification_record.participant_id=verification.participant_id
       and verification_record.privacy_domain_id=verification.privacy_domain_id
       and verification_record.principal_id=verification.principal_id and verification_record.operation_id=verification.operation_id
       and verification_record.action_intent_id=verification.action_intent_id
       and verification_record.catalog_operation_id=verification.catalog_operation_id
       and verification_record.input_digest=verification.candidate_digest
       and verification_record.webauthn_assertion_binding_digest=verification.webauthn_assertion_binding_digest
       and verification_record.terminal_state='COMMITTED'
     join control.outbox_event verification_event on verification_event.participant_id=verification.participant_id
       and verification_event.privacy_domain_id=verification.privacy_domain_id
       and verification_event.aggregate_type=verification.aggregate_type and verification_event.aggregate_id=verification.aggregate_id
       and verification_event.event_type='openpc.identity.webauthn-verification.mutation.committed.v1'
       and verification_event.payload_cbor=verification.evidence_cbor and verification_event.payload_digest=verification.evidence_digest
       and verification_event.cose_sign1=verification.cose_sign1
       and verification_event.webauthn_assertion_binding_digest=verification.webauthn_assertion_binding_digest
     join control.credential credential on credential.participant_id=verification.participant_id
       and credential.principal_id=verification.principal_id and credential.credential_id=verification.signer_credential_id
       and credential.kind='WEBAUTHN' and credential.state='ACTIVE'
       and credential.valid_from<=clock_timestamp() and (credential.valid_until is null or credential.valid_until>clock_timestamp())
       and challenge.signer_credential_id=credential.credential_id and challenge.signer_credential_epoch=credential.credential_epoch
     where record.participant_id=$1 and record.privacy_domain_id=$2 and record.principal_id=$3
       and record.action_intent_id=$5 and record.catalog_operation_id=$6 and record.idempotency_key=$7
       and record.input_digest=$9 and record.expected_aggregate_version=$10::bigint and record.operation_id=$18
       and record.terminal_state='COMMITTED' and record.expires_at>clock_timestamp()
       and record.result_payload is not null and record.result_digest is not null and record.result_aggregate_version is not null
       and not exists (select 1 from control.mutation_evidence other where other.participant_id=challenge.participant_id
         and other.mfa_challenge_id=challenge.mfa_challenge_id and other.catalog_operation_id<>'ID-OP-WEBAUTHN-VERIFY'
         and other.operation_id<>record.operation_id)
     ${lockCurrent ? 'for share of challenge,credential' : ''}`,
    [
      input.participantId,
      input.privacyDomainId,
      input.principalId,
      input.sessionId,
      input.actionIntentId,
      input.catalogOperationId,
      input.idempotencyKey,
      input.resourceId,
      input.candidateDigest,
      input.expectedRevision,
      input.approvalRequestId,
      input.checkerPrincipalId,
      input.checkerCredentialId,
      input.evidenceCbor,
      input.evidenceDigest,
      input.coseSign1,
      input.aggregateType,
      input.operationId,
    ],
  );
  const original = records.rows[0];
  if (
    records.rowCount !== 1 ||
    !original ||
    !canonicalAuthorizationDigestBytes(original.result).equals(original.resultDigest) ||
    original.result.operationId !== input.operationId ||
    original.result.resourceRef !== `urn:openpc:resource:${input.resourceId}` ||
    original.result.actionIntentId !== input.actionIntentId ||
    original.result.idempotencyKey !== input.idempotencyKey ||
    original.result.revision !== original.resultRevision ||
    original.result.intentDigest !== `sha256:${original.actionDigest.toString('hex')}` ||
    (input.assertionBindingDigest !== undefined &&
      !input.assertionBindingDigest.equals(original.webauthnAssertionBindingDigest))
  )
    fail();

  const assurance = await client.query(
    `select session.session_id from control.session session
     join control.participant participant on participant.participant_id=session.participant_id
       and participant.state='ACTIVE' and participant.authority_epoch=session.participant_epoch
     join control.principal principal on principal.participant_id=session.participant_id
       and principal.principal_id=session.principal_id and principal.state='ACTIVE' and principal.authority_epoch=session.authority_epoch
     join control.mfa_challenge current_challenge on current_challenge.participant_id=session.participant_id
       and current_challenge.principal_id=session.principal_id and current_challenge.session_id=session.session_id
       and current_challenge.mfa_challenge_id=session.step_up_mfa_challenge_id
       and current_challenge.consumed_at=session.step_up_verified_at
     join control.credential current_credential on current_credential.participant_id=current_challenge.participant_id
       and current_credential.principal_id=current_challenge.principal_id
       and current_credential.credential_id=current_challenge.signer_credential_id
       and current_credential.credential_epoch=current_challenge.signer_credential_epoch
       and current_credential.kind='WEBAUTHN' and current_credential.state='ACTIVE'
       and current_credential.valid_from<=clock_timestamp()
       and (current_credential.valid_until is null or current_credential.valid_until>clock_timestamp())
     where session.participant_id=$1 and session.principal_id=$2 and session.session_id=$3 and session.state='ACTIVE'
       and session.idle_expires_at>clock_timestamp() and session.absolute_expires_at>clock_timestamp()
       and openpc.session_step_up_valid_until(session.participant_id,session.session_id,session.principal_id)>clock_timestamp()
     ${lockCurrent ? 'for share of session,participant,principal,current_challenge,current_credential' : ''}`,
    [input.participantId, input.principalId, input.sessionId],
  );
  if (assurance.rowCount !== 1) throw new IdentityKernelError('PC-AUTH-0005');

  const events = await client.query<EventRow>(
    `select event.event_id as "eventId",event.event_type as "eventType",event.payload_cbor as payload,
       event.payload_digest as "payloadDigest",event.cose_sign1 as "coseSign1",
       event.webauthn_assertion_binding_digest as "assertionDigest",event.receipt_id as "receiptId",
       audit.receipt_cbor as receipt,audit.receipt_digest as "receiptDigest"
     from control.outbox_event event left join control.audit_occurrence audit
       on audit.participant_id=event.participant_id and audit.privacy_domain_id=event.privacy_domain_id
       and audit.receipt_id=event.receipt_id and audit.operation_id=$3 and audit.idempotency_record_id=$4
       and audit.action_intent_id=$5 and audit.catalog_operation_id=$6 and audit.aggregate_type=$7 and audit.aggregate_id=$8
       and audit.candidate_digest=$9 and audit.before_revision=$10::numeric and audit.after_revision=$11::numeric
     where event.participant_id=$1 and event.privacy_domain_id=$2 and event.aggregate_type=$7 and event.aggregate_id=$8`,
    [
      input.participantId,
      input.privacyDomainId,
      input.operationId,
      original.idempotencyRecordId,
      input.actionIntentId,
      input.catalogOperationId,
      input.aggregateType,
      input.resourceId,
      input.candidateDigest,
      input.expectedRevision,
      original.resultRevision,
    ],
  );
  const matches = events.rows.filter((event) => {
    if (!hash(event.payload).equals(event.payloadDigest)) return false;
    if (event.receiptId === null) {
      if (event.eventType !== legacyEvents[input.catalogOperationId]) return false;
      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(event.payload.toString('utf8')) as Record<string, unknown>;
      } catch {
        return false;
      }
      return (
        Object.keys(payload).sort().join(',') ===
          'aggregateId,aggregateType,authorizationEvidenceDigest,candidateDigest,eventId,eventType,participantId,privacyDomainId,revision' &&
        payload.aggregateId === input.resourceId &&
        payload.aggregateType === input.aggregateType &&
        payload.participantId === input.participantId &&
        payload.privacyDomainId === input.privacyDomainId &&
        payload.candidateDigest === `sha256:${input.candidateDigest.toString('hex')}` &&
        payload.revision === original.resultRevision &&
        payload.authorizationEvidenceDigest === `sha256:${input.evidenceDigest.toString('hex')}` &&
        payload.eventId === event.eventId &&
        payload.eventType === event.eventType &&
        canonicalAuthorizationDigestBytes(payload).equals(event.payloadDigest) &&
        event.coseSign1?.equals(input.coseSign1) === true &&
        event.assertionDigest?.equals(original.webauthnAssertionBindingDigest) === true
      );
    }
    if (
      event.eventType !== commandCommittedEventType ||
      event.receiptId !== input.operationId ||
      !event.receipt ||
      !event.receiptDigest ||
      !hash(event.receipt).equals(event.receiptDigest)
    )
      return false;
    try {
      const receipt = decodeAdmittedReceipt(event.receipt);
      return (
        receipt.receiptId === input.operationId &&
        receipt.operationId === input.operationId &&
        receipt.participantId === input.participantId &&
        receipt.privacyDomainId === input.privacyDomainId &&
        receipt.actionIntentId === input.actionIntentId &&
        receipt.catalogOperationId === input.catalogOperationId &&
        receipt.aggregateType === input.aggregateType &&
        receipt.aggregateId === input.resourceId &&
        receipt.idempotencyRecordId === original.idempotencyRecordId &&
        receipt.candidateDigest.equals(input.candidateDigest) &&
        receipt.before.revision === BigInt(input.expectedRevision) &&
        receipt.after.revision === BigInt(original.resultRevision) &&
        receipt.actionIntentDigest.equals(original.actionDigest) &&
        receipt.authorizationEvidence.some(
          (e) =>
            e.evidenceId === original.approvalEvidenceId &&
            e.evidenceDigest.equals(input.evidenceDigest),
        ) &&
        receipt.authorizationEvidence.some(
          (e) =>
            e.evidenceId === original.verificationEvidenceId &&
            e.evidenceDigest.equals(original.webauthnEvidenceDigest),
        ) &&
        receipt.outboxEvents.some(
          (e) =>
            e.eventId === event.eventId &&
            e.eventType === event.eventType &&
            e.payloadDigest.equals(event.payloadDigest),
        ) &&
        event.payload.equals(
          encodeCommandCommitted({
            commandId: input.operationId,
            aggregateRef: `urn:openpc:${input.aggregateType}:${input.resourceId}`,
            actionIntentId: input.actionIntentId,
            intentDigest: `sha256:${original.actionDigest.toString('hex')}`,
          }),
        )
      );
    } catch {
      return false;
    }
  });
  if (matches.length !== 1) fail();
  return original;
}

function retainedProof(original: CommittedRow): StepUpRow {
  return {
    mfaChallengeId: original.mfaChallengeId,
    webauthnSessionId: original.webauthnSessionId,
    webauthnSignerCredentialId: original.webauthnSignerCredentialId,
    webauthnAssertionBindingDigest: original.webauthnAssertionBindingDigest,
    webauthnEvidenceCbor: original.webauthnEvidenceCbor,
    webauthnEvidenceDigest: original.webauthnEvidenceDigest,
    webauthnCoseSign1: original.webauthnCoseSign1,
  };
}
