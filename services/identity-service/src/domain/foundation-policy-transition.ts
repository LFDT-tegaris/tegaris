import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { canonicalAuthorizationDigestBytes } from '../contracts/authorization.js';
import { consumeLiveStepUpRecord } from '../db/live-step-up.js';
import { encodeFoundationPolicy, type FoundationPolicy } from './foundation-policy.js';
import { IdentityKernelError } from './identity-errors.js';
import type { verifyFoundationPolicyApproval } from './foundation-policy-approval-verification.js';
import type { authorizeLocalConfigurationMutation } from './local-configuration-authorization.js';
import type { StoredFoundationPolicy } from './foundation-policy-store.js';
import { localOperationId } from './local-operation-id.js';

type Approval = Awaited<ReturnType<typeof verifyFoundationPolicyApproval>>;
type Proof = Extract<
  Awaited<ReturnType<typeof authorizeLocalConfigurationMutation>>,
  { evidenceKind: 'USER_WEBAUTHN' }
>;

/** The caller holds the policy and authority fences, and verifies the successor signature. */
export async function commitFoundationPolicySuccessor(
  client: PoolClient,
  input: {
    readonly operationId: string;
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly approvalRequestId: string;
    readonly candidateDigest: string;
    readonly current: StoredFoundationPolicy;
    readonly candidate: FoundationPolicy;
    readonly signature: Buffer;
    readonly approval: Approval;
    readonly proof: Proof;
    readonly idempotencyExpiresAt: Date;
  },
) {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  const digest = Buffer.from(input.candidateDigest.slice(7), 'hex');
  const semanticCbor = encodeFoundationPolicy(input.candidate);
  const semanticDigest = createHash('sha256').update(semanticCbor).digest();
  const successorId = localOperationId();
  const result = {
    policyId: successorId,
    revision: input.candidate.revision,
    digest: `sha256:${semanticDigest.toString('hex')}`,
  };
  await client.query(
    `insert into control.idempotency_record
     (participant_id,privacy_domain_id,principal_id,action_intent_id,catalog_operation_id,idempotency_key,
      operation_id,input_digest,webauthn_assertion_binding_digest,expected_aggregate_version,expires_at)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
    [
      input.participantId,
      input.privacyDomainId,
      input.approval.maker.principalId,
      foundationPolicyAdministration.updateAction,
      foundationPolicyAdministration.updateOperation,
      input.approval.idempotencyKey,
      input.operationId,
      digest,
      input.approval.stepUp.assertionBindingDigest,
      input.approval.expectedRevision,
      input.idempotencyExpiresAt,
    ],
  );
  await consumeLiveStepUpRecord(client, input.approval.stepUpBinding, input.approval.stepUp);
  const timestamp = await client.query<{ activated_at: Date }>(
    'select clock_timestamp() as activated_at',
  );
  const activatedAt = timestamp.rows[0]?.activated_at;
  if (!activatedAt) throw denied();
  await client.query('set local role openpc_platform_initial_runtime');
  try {
    const superseded = await client.query(
      `update control.foundation_policy set state='SUPERSEDED',superseded_at=$3
       where participant_id=$1 and policy_id=$2 and state='ACTIVE'`,
      [input.participantId, input.current.policyId, activatedAt],
    );
    if (superseded.rowCount !== 1) throw denied();
    await client.query(
      `insert into control.foundation_policy
       (policy_id,installation_id,participant_id,document,semantic_cbor,semantic_digest,cose_sign1,state,activated_at)
       values($1,$2,$3,$4,$5,$6,$7,'ACTIVE',$8)`,
      [
        successorId,
        input.candidate.installationId,
        input.participantId,
        input.candidate,
        semanticCbor,
        semanticDigest,
        input.signature,
        activatedAt,
      ],
    );
  } finally {
    await client.query('reset role');
  }
  const consumed = await client.query(
    `update control.mutation_candidate candidate set state='CONSUMED',consumed_operation_id=$1,updated_at=clock_timestamp()
     from control.approval_request approval where approval.participant_id=$2 and approval.privacy_domain_id=$3
      and approval.approval_request_id=$4 and approval.state='APPROVED'
      and candidate.participant_id=approval.participant_id and candidate.privacy_domain_id=approval.privacy_domain_id
      and candidate.mutation_candidate_id=approval.subject_id and candidate.candidate_digest=$5
      and candidate.state='APPROVED'`,
    [
      input.operationId,
      input.participantId,
      input.privacyDomainId,
      input.approvalRequestId,
      digest,
    ],
  );
  if (consumed.rowCount !== 1) throw denied();
  const sequence = await client.query<{ last_sequence: string }>(
    `insert into control.outbox_aggregate_head(participant_id,aggregate_type,aggregate_id,last_sequence)
     values($1,$2,$3,1) on conflict(participant_id,aggregate_type,aggregate_id)
     do update set last_sequence=control.outbox_aggregate_head.last_sequence+1,updated_at=clock_timestamp()
     returning last_sequence::text`,
    [input.participantId, foundationPolicyAdministration.resourceType, input.current.policyId],
  );
  if (sequence.rowCount !== 1) throw denied();
  await client.query(
    `insert into control.mutation_evidence
     (participant_id,privacy_domain_id,operation_id,principal_id,checker_principal_id,action_intent_id,catalog_operation_id,
      aggregate_type,aggregate_id,aggregate_version,candidate_digest,approval_request_id,mfa_challenge_id,
      bound_participant_epoch,bound_principal_epoch,bound_authority_envelope_id,bound_envelope_epoch,bound_assignment_id,
      signer_credential_id,webauthn_assertion_binding_digest,evidence_cbor,evidence_digest,cose_sign1)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`,
    [
      input.participantId,
      input.privacyDomainId,
      input.operationId,
      input.approval.maker.principalId,
      input.approval.checker.principalId,
      foundationPolicyAdministration.updateAction,
      foundationPolicyAdministration.updateOperation,
      foundationPolicyAdministration.resourceType,
      input.current.policyId,
      input.approval.expectedRevision,
      digest,
      input.approvalRequestId,
      input.approval.stepUp.mfaChallengeId,
      input.approval.maker.participantEpoch,
      input.approval.maker.principalEpoch,
      input.approval.maker.authorityEnvelopeId,
      input.approval.maker.authorityEpoch,
      input.approval.maker.assignmentId,
      input.proof.signerCredentialId,
      input.approval.stepUp.assertionBindingDigest,
      input.proof.evidenceCbor,
      input.proof.evidenceDigest,
      input.proof.coseSign1,
    ],
  );
  await client.query(
    `insert into control.outbox_event(participant_id,privacy_domain_id,event_id,event_type,aggregate_type,aggregate_id,
       aggregate_sequence,payload_cbor,payload_digest,cose_sign1,webauthn_assertion_binding_digest,occurred_at)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,clock_timestamp())`,
    [
      input.participantId,
      input.privacyDomainId,
      localOperationId(),
      'openpc.identity.platform-control-policy.mutation.committed.v1',
      foundationPolicyAdministration.resourceType,
      input.current.policyId,
      sequence.rows[0]!.last_sequence,
      input.proof.evidenceCbor,
      input.proof.evidenceDigest,
      input.proof.coseSign1,
      input.approval.stepUp.assertionBindingDigest,
    ],
  );
  await client.query(
    `update control.idempotency_record set result_digest=$2,result_payload=$3,terminal_state='COMMITTED',result_aggregate_version=$4
     where participant_id=$1 and operation_id=$5`,
    [
      input.participantId,
      canonicalAuthorizationDigestBytes(result),
      result,
      String(input.candidate.revision),
      input.operationId,
    ],
  );
  return result;
}
