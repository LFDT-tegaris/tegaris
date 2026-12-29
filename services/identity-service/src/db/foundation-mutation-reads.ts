import type { PoolClient } from 'pg';
import { currentMutationCandidateSql } from './mutation-candidate-fence.js';

/** Retained attempts share a digest; only the unsuperseded attempt may satisfy the fence. */
export async function hasCurrentFoundationMutationCandidate(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    makerPrincipalId: string;
    digest: Buffer;
    actionIntentId: string;
    catalogOperationId: string;
    activatedAt: Date;
  },
): Promise<boolean> {
  const result = await client.query(
    `select 1 from control.mutation_candidate candidate
       where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
         and candidate.maker_principal_id=$3 and candidate.candidate_digest=$4
         and candidate.action_intent_id=$5 and candidate.catalog_operation_id=$6
         and candidate.created_at >= $7 and ${currentMutationCandidateSql('candidate')}`,
    [
      input.participantId,
      input.privacyDomainId,
      input.makerPrincipalId,
      input.digest,
      input.actionIntentId,
      input.catalogOperationId,
      input.activatedAt,
    ],
  );
  return result.rowCount === 1;
}
