import type { PoolClient } from 'pg';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';

/** Custody only. Caller holds the current provider/policy fences and separately
 * enforces current authority, approval and exact active governing provenance. */
export async function hasCommittedProviderUpdate(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    resourceId: string;
    revision: string;
    fingerprint: string;
    state: string;
  },
): Promise<boolean> {
  if (!['REGISTERED', 'SHADOW'].includes(input.state)) return false;
  const resultRevision = BigInt(input.revision) - (input.state === 'SHADOW' ? 1n : 0n);
  if (resultRevision < 2n) return false;
  const found = await client.query<{ count: string }>(
    `select count(*)::text as count from control.mutation_candidate candidate
       join control.idempotency_record result on result.participant_id=candidate.participant_id
        and result.privacy_domain_id=candidate.privacy_domain_id
        and result.operation_id=candidate.consumed_operation_id
        and result.input_digest=candidate.candidate_digest
        and result.action_intent_id=candidate.action_intent_id
        and result.catalog_operation_id=candidate.catalog_operation_id
        and result.expected_aggregate_version=candidate.expected_revision
        and result.terminal_state='COMMITTED' and result.result_payload->>'state'='SUCCEEDED'
        and result.result_aggregate_version=$5::bigint
        and result.result_payload->>'resourceRef'='urn:openpc:resource:'||candidate.resource_id::text
      where candidate.participant_id=$1 and candidate.privacy_domain_id=$2 and candidate.resource_id=$3
        and candidate.catalog_operation_id='CFG-OP-UPDATE-PROVIDER-PROFILE' and candidate.state='CONSUMED'
        and candidate.expected_revision+1=$5::bigint
        and candidate.candidate_digest=sha256(convert_to(openpc.signing_canonical_json(candidate.candidate_document),'UTF8'))
        and candidate.candidate_document->>'replacementDigest'=$4
        and ($6::text='REGISTERED' or 1=(select count(*) from control.provider_probe_observation observation
          where observation.participant_id=candidate.participant_id
            and observation.privacy_domain_id=candidate.privacy_domain_id
            and observation.provider_profile_id=candidate.resource_id
            and observation.source_revision=$5::bigint and observation.observed_revision=$5::bigint+1
            and observation.input_digest=$4 and observation.state='OBSERVED'))`,
    [
      input.participantId,
      input.privacyDomainId,
      input.resourceId,
      input.fingerprint,
      resultRevision.toString(),
      input.state,
    ],
  );
  if (found.rows[0]?.count !== '0' && found.rows[0]?.count !== '1')
    throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
  return found.rows[0]?.count === '1';
}
