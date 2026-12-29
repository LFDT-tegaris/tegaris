import type { PoolClient } from 'pg';
import type { Assignment, Delegation } from './authority-kernel.js';
import { ParticipantKernelError } from './participant-errors.js';
import {
  onboardingOperations,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { currentMutationCandidateSql } from '../../../identity-service/src/db/mutation-candidate-fence.js';

const operations = [
  onboardingOperations.createAssignment,
  onboardingOperations.narrowAssignmentScope,
  onboardingOperations.revokeAssignment,
  onboardingOperations.issueDelegation,
  onboardingOperations.revokeDelegation,
];

/** Shared stored-attempt integrity checks for exact detail and bounded summary reads. */
export const grantAttemptIntegrityColumns = `
      (select count(*)::int from control.mutation_candidate child
        where child.predecessor_candidate_id=c.mutation_candidate_id) child_count,
      (c.predecessor_candidate_id is null or coalesce(
        prior.subject_type='CONFIGURATION_CANDIDATE' and prior.subject_id=parent.mutation_candidate_id
        and prior.subject_digest=parent.candidate_digest and prior.subject_version=parent.expected_revision
        and prior.action_intent_id=parent.action_intent_id and prior.maker_principal_id=parent.maker_principal_id
        and row(parent.participant_id,parent.privacy_domain_id,parent.resource_id,parent.candidate_digest,
          parent.candidate_document,parent.idempotency_key,parent.catalog_operation_id,parent.action_intent_id,
          parent.resource_type,parent.operation_class,parent.expected_revision,parent.maker_principal_id)=
          row(c.participant_id,c.privacy_domain_id,c.resource_id,c.candidate_digest,c.candidate_document,
          c.idempotency_key,c.catalog_operation_id,c.action_intent_id,c.resource_type,c.operation_class,c.expected_revision,c.maker_principal_id)
        and c.attempt=parent.attempt+1 and own.approval_request_id is not null
        and own.checker_principal_id is not distinct from prior.checker_principal_id,false)) predecessor_valid,
      (successor.mutation_candidate_id is null or coalesce(
        row(successor.participant_id,successor.privacy_domain_id,successor.resource_id,successor.candidate_digest,
          successor.candidate_document,successor.idempotency_key,successor.catalog_operation_id,successor.action_intent_id,
          successor.resource_type,successor.operation_class,successor.expected_revision,successor.maker_principal_id)=
          row(c.participant_id,c.privacy_domain_id,c.resource_id,c.candidate_digest,c.candidate_document,
          c.idempotency_key,c.catalog_operation_id,c.action_intent_id,c.resource_type,c.operation_class,c.expected_revision,c.maker_principal_id)
        and successor.attempt=c.attempt+1 and successor_prior.subject_id=c.mutation_candidate_id
        and successor_prior.subject_type='CONFIGURATION_CANDIDATE'
        and successor_prior.subject_digest=c.candidate_digest and successor_prior.subject_version=c.expected_revision
        and successor_prior.action_intent_id=c.action_intent_id and successor_prior.maker_principal_id=c.maker_principal_id
        and successor_approval.approval_request_id is not null
        and successor_approval.checker_principal_id is not distinct from successor_prior.checker_principal_id,false)) successor_valid`;
export const grantAttemptJoins = `
    from control.mutation_candidate c
    left join control.approval_request own on own.participant_id=c.participant_id
      and own.privacy_domain_id=c.privacy_domain_id and own.subject_type='CONFIGURATION_CANDIDATE'
      and own.subject_id=c.mutation_candidate_id and own.subject_digest=c.candidate_digest
      and own.subject_version=c.expected_revision and own.action_intent_id=c.action_intent_id
      and own.maker_principal_id=c.maker_principal_id
    left join control.mutation_candidate parent on parent.mutation_candidate_id=c.predecessor_candidate_id
    left join control.approval_request prior on prior.approval_request_id=c.predecessor_approval_id
      and prior.participant_id=c.participant_id and prior.privacy_domain_id=c.privacy_domain_id
    left join control.mutation_candidate successor on successor.predecessor_candidate_id=c.mutation_candidate_id
    left join control.approval_request successor_prior on successor_prior.approval_request_id=successor.predecessor_approval_id
      and successor_prior.participant_id=c.participant_id and successor_prior.privacy_domain_id=c.privacy_domain_id
    left join control.approval_request successor_approval on successor_approval.participant_id=successor.participant_id
      and successor_approval.privacy_domain_id=successor.privacy_domain_id and successor_approval.subject_type='CONFIGURATION_CANDIDATE'
      and successor_approval.subject_id=successor.mutation_candidate_id and successor_approval.subject_digest=successor.candidate_digest
      and successor_approval.subject_version=successor.expected_revision and successor_approval.action_intent_id=successor.action_intent_id
      and successor_approval.maker_principal_id=successor.maker_principal_id`;

/** Digest identifies business intent; an approval selects its exact historical
 * attempt. Without that selector only one unsuperseded attempt is admissible. */
export async function readGrantProposalAttempt(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  candidateDigest: string,
  approvalRequestId?: string,
  resourceId?: string,
) {
  const result = await client.query<{
    resource_id: string;
    catalog_operation_id: string;
    expected_revision: string;
    state: string;
    expires_at: Date;
    candidate_document: (Assignment | Delegation) & { previousScopeDigest?: string };
    attempt_id: string;
    attempt: string;
    predecessor_approval_id: string | null;
    successor_approval_id: string | null;
    child_count: number;
    predecessor_valid: boolean;
    successor_valid: boolean;
  }>(
    `select c.resource_id::text,c.catalog_operation_id,c.expected_revision::text,c.state,c.expires_at,c.candidate_document,
      c.mutation_candidate_id::text attempt_id,c.attempt::text,c.predecessor_approval_id::text,
      successor_approval.approval_request_id::text successor_approval_id,
      ${grantAttemptIntegrityColumns}
    ${grantAttemptJoins}
    where c.participant_id=$1 and c.privacy_domain_id=$2 and c.candidate_digest=$3
      and c.catalog_operation_id=any($4::text[]) and ($6::uuid is null or c.resource_id=$6::uuid)
      and case when $5::uuid is null then ${currentMutationCandidateSql('c')}
        else exists(select 1 from control.approval_request selected where selected.participant_id=c.participant_id
          and selected.privacy_domain_id=c.privacy_domain_id and selected.approval_request_id=$5
          and selected.subject_type='CONFIGURATION_CANDIDATE' and selected.subject_id=c.mutation_candidate_id
          and selected.subject_digest=c.candidate_digest and selected.subject_version=c.expected_revision
          and selected.action_intent_id=c.action_intent_id and selected.maker_principal_id=c.maker_principal_id) end
    for share of c`,
    [
      participantId,
      privacyDomainId,
      Buffer.from(candidateDigest.slice(7), 'hex'),
      operations,
      approvalRequestId ?? null,
      resourceId ?? null,
    ],
  );
  const row = result.rows[0];
  if (
    result.rowCount !== 1 ||
    !row ||
    !row.predecessor_valid ||
    !row.successor_valid ||
    row.child_count > 1 ||
    (row.child_count === 1) !== (row.successor_approval_id !== null)
  )
    throw new ParticipantKernelError(onboardingErrors.resourceNotFound);
  return row;
}
