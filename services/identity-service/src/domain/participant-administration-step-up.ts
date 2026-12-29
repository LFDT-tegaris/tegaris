import type { PoolClient } from 'pg';
import { administrativeOperation } from '@openpc/security-kernel';
import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import type { PolicyAuthorizationRequest } from './policy-authorization.js';

/** Resolve a step-up action to the maker's retained, server-registered operation. */
export async function participantAdministrationStepUpOperation(
  client: PoolClient,
  participantId: string,
  principalId: string,
  input: PolicyAuthorizationRequest,
) {
  if (
    input.catalogOperationId ||
    !input.stepUpCandidateDigest ||
    !/^sha256:[0-9a-f]{64}$/u.test(input.stepUpCandidateDigest)
  )
    return undefined;
  const result = await client.query<{
    action_intent_id: string;
    catalog_operation_id: string;
    resource_type: string;
    operation_class: string;
  }>(
    `select candidate.action_intent_id,candidate.catalog_operation_id,candidate.resource_type,candidate.operation_class
     from control.mutation_candidate candidate
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
       and candidate.maker_principal_id=$3 and candidate.action_intent_id=$4
       and candidate.resource_id=$5 and candidate.candidate_digest=$6
       and candidate.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED')
       and candidate.expires_at>clock_timestamp() and ${currentMutationCandidateSql('candidate')}`,
    [
      participantId,
      input.privacyDomainId,
      principalId,
      input.actionIntentId,
      input.resourceId,
      Buffer.from(input.stepUpCandidateDigest.slice(7), 'hex'),
    ],
  );
  const candidate = result.rows[0];
  if (result.rowCount !== 1 || !candidate) return undefined;
  const operation = administrativeOperation({
    actionIntentId: candidate.action_intent_id,
    catalogOperationId: candidate.catalog_operation_id,
    resourceType: candidate.resource_type,
    operationClass: candidate.operation_class,
  });
  return operation?.context === 'PARTICIPANT' ? operation : undefined;
}
