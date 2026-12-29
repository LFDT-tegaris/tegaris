import type { PoolClient } from 'pg';
import { decodeEnvelopeProposal } from '@openpc/security-kernel';
import type { PolicyAuthorizationRequest } from '../domain/policy-authorization.js';
import { findEnvelopeProposal } from './identity-envelope-proposal.js';

/** Resolve only the immutable, locally issued proposal. This selects the
 * business permission; current authority, Foundation policy and the effect
 * owner's independent approval/proof fences still have to succeed. */
export async function participantEnvelopePolicySubject(
  client: PoolClient,
  participantId: string,
  principalId: string,
  input: Pick<
    PolicyAuthorizationRequest,
    | 'privacyDomainId'
    | 'actionIntentId'
    | 'resourceId'
    | 'catalogOperationId'
    | 'approvalCandidateDigest'
    | 'stepUpCandidateDigest'
  >,
) {
  if (input.catalogOperationId) return undefined;
  const requesting =
    input.actionIntentId === 'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1' &&
    input.approvalCandidateDigest !== undefined &&
    input.resourceId === principalId;
  const proving =
    input.actionIntentId === 'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1' &&
    input.stepUpCandidateDigest !== undefined;
  const approving = input.actionIntentId === 'ACT-POLICY_APPROVE_REQUEST-V1';
  if (!requesting && !proving && !approving) return undefined;
  if (requesting && !/^sha256:[0-9a-f]{64}$/u.test(input.approvalCandidateDigest!))
    return undefined;
  const result = await client.query<{ digest: Buffer; created_at: Date }>(
    `select p.proposal_digest as digest,p.created_at
     from control.identity_envelope_proposal p
     left join control.approval_request a on a.participant_id=p.participant_id
       and a.privacy_domain_id=p.privacy_domain_id and a.approval_request_id=p.submission_approval_id
       and a.subject_type='AUTHORITY_ENVELOPE' and a.subject_id=p.envelope_id
       and a.subject_digest=p.proposal_digest and a.subject_version=1
       and a.maker_principal_id=p.maker_principal_id
       and a.action_intent_id='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'
     where p.participant_id=$1 and p.privacy_domain_id=$2 and p.target_participant_id=$1
       and (case when $4 then p.proposal_digest=$5
         when $6 then p.envelope_id::text=$7 else a.approval_request_id::text=$7 end)
       and (case when $4 or $6 then p.state='DRAFT' and p.row_version=1 and p.maker_principal_id=$3
         else ((p.state='SUBMITTED' and p.row_version=2) or (p.state='APPROVED' and p.row_version=3))
           and p.maker_principal_id<>$3 and (a.checker_principal_id is null or a.checker_principal_id=$3)
           and a.state in ('OPEN','APPROVED') and a.expires_at>clock_timestamp() end)`,
    [
      participantId,
      input.privacyDomainId,
      principalId,
      requesting,
      requesting ? Buffer.from(input.approvalCandidateDigest!.slice(7), 'hex') : null,
      proving,
      input.resourceId,
    ],
  );
  const row = result.rows[0];
  if (result.rowCount !== 1 || !row) return undefined;
  const stored = await findEnvelopeProposal(
    client,
    { participantId, privacyDomainId: input.privacyDomainId },
    row.digest,
  );
  if (!stored) return undefined;
  const proposal = decodeEnvelopeProposal(stored.bytes);
  if (
    proposal.issuance !== 'PARTICIPANT_ROOT' ||
    proposal.issuer.kind !== 'PARTICIPANT' ||
    proposal.participantId !== participantId ||
    proposal.issuer.authority.participantId !== participantId ||
    BigInt(proposal.usable.validUntilNs) <= BigInt(Date.now()) * 1_000_000n ||
    BigInt(proposal.grantable.validUntilNs) <= BigInt(Date.now()) * 1_000_000n
  )
    return undefined;
  if (requesting) {
    const collisions = await client.query<{ count: string }>(
      `select ((select count(*) from control.mutation_candidate where participant_id=$1 and privacy_domain_id=$2 and candidate_digest=$3)+
       (select count(*) from control.policy_version where participant_id=$1 and privacy_domain_id=$2 and semantic_digest=$3)+
       (select count(*) from control.identity_envelope_proposal where participant_id=$1 and privacy_domain_id=$2 and proposal_digest=$3))::text count`,
      [participantId, input.privacyDomainId, row.digest],
    );
    if (collisions.rows[0]?.count !== '1') return undefined;
  }
  return {
    actionIntentId: 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1',
    catalogOperationId: 'ID-OP-ENVELOPE-CREATE',
    resourceType: 'participant',
    operationClass: 'UPDATE',
    resourceId: stored.envelopeId,
    createdAt: row.created_at,
  };
}
