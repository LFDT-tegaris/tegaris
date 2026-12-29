import { hasCommittedProviderUpdate } from './provider-update-continuation.js';
import type { PoolClient } from 'pg';
import {
  ConfigurationRepositoryError,
  configurationErrorCodes,
  type MutationContext,
} from '../persistence/types.js';

type ProviderProvenanceContext = Pick<MutationContext, 'resourceId' | 'expectedRevision'> & {
  authorization: Pick<MutationContext['authorization'], 'participantId' | 'privacyDomainId'>;
};

/** The prior qualification is custody, not a current policy or serving grant.
 * Current authority and the exact candidate are fenced by the atomic owner;
 * qualification separately requires a fresh observation of the current input. */
export async function providerMutationProvenance(
  client: PoolClient,
  context: ProviderProvenanceContext,
  fingerprint: string,
  phase: 'UPDATE' | 'QUALIFY',
): Promise<string | null> {
  const scope = [context.authorization.participantId, context.authorization.privacyDomainId];
  // Match the existing statement fence before locking a provider row.
  await client.query(
    `select pg_advisory_xact_lock(hashtextextended('openpc-policy-generations:'||$1::text||':'||$2::text,0))`,
    scope,
  );
  const selected = await client.query<{
    fingerprint: string;
    policy: string | null;
    state: string;
    revision: string;
  }>(
    `select behavior_fingerprint as fingerprint,policy_generation_digest as policy,state,revision::text
       from control.provider_profile
      where participant_id=$1 and privacy_domain_id=$2 and provider_profile_id=$3
        and revision=$4 and state<>'RETIRED' for update`,
    [...scope, context.resourceId, context.expectedRevision],
  );
  if (selected.rows.length !== 1)
    throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
  const current = selected.rows[0]!;
  const priorRevision =
    phase === 'UPDATE' ? current.revision : (BigInt(current.revision) - 2n).toString();
  const witnesses = await client.query<{ count: string }>(
    `select count(*)::text as count from control.configuration_work work
       join control.idempotency_record result on result.participant_id=work.participant_id
        and result.privacy_domain_id=work.privacy_domain_id and result.operation_id=work.operation_id
        and result.terminal_state='COMMITTED' and result.result_payload->>'state'='SUCCEEDED'
        and result.result_aggregate_version=$5::bigint
       join control.provider_probe_observation observation
         on observation.observation_id::text=work.result_receipt->>'liveObservationId'
        and observation.observation_digest=work.result_receipt->>'liveObservationDigest'
        and observation.provider_profile_id=work.resource_id
        and observation.participant_id=work.participant_id and observation.privacy_domain_id=work.privacy_domain_id
        and observation.input_digest=work.input_digest and observation.configuration_digest=work.configuration_digest
        and observation.state='OBSERVED' and observation.observed_revision+2=$5::bigint
      where work.participant_id=$1 and work.privacy_domain_id=$2 and work.resource_id=$3
        and work.work_kind='PROVIDER_QUALIFICATION' and work.state='COMPLETED' and work.input_digest=$4
        and work.policy_generation_digest is not distinct from $6
        and ($7::text<>'UPDATE' or observation.observation_id=(select qualification_observation_id
          from control.provider_profile where provider_profile_id=$3))`,
    [...scope, context.resourceId, current.fingerprint, priorRevision, current.policy, phase],
  );
  const updatingQualified = phase === 'UPDATE' && ['QUALIFIED', 'ACTIVE'].includes(current.state);
  const continuingUpdate =
    (phase === 'UPDATE' || current.fingerprint === fingerprint) &&
    (await hasCommittedProviderUpdate(client, {
      participantId: scope[0]!,
      privacyDomainId: scope[1]!,
      resourceId: context.resourceId,
      revision: current.revision,
      fingerprint: current.fingerprint,
      state: current.state,
    }));
  // A later unqualified head must have update custody. Never reinterpret a
  // broken continuation as initial preparation under another policy.
  if (
    !continuingUpdate &&
    phase === 'UPDATE' &&
    ((current.state === 'REGISTERED' && BigInt(current.revision) > 1n) ||
      (current.state === 'SHADOW' && BigInt(current.revision) > 2n))
  )
    throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
  if (updatingQualified || continuingUpdate) {
    // The previous qualification is historical custody for UPDATE only. It
    // cannot qualify a changed fingerprint or a replacement configuration.
    // Further UPDATE and QUALIFY follow the exact committed update. QUALIFY
    // still requires a fresh observation of the sole current configuration.
    if (updatingQualified && witnesses.rows[0]?.count !== '1')
      throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
    return null;
  }
  // Initial registration and quarantine recovery are separately governed by
  // the atomic mutation owner; a qualification still binds the live probe.
  if (
    (current.state === 'REGISTERED' && current.revision === '1') ||
    (current.state === 'SHADOW' && current.revision === '2') ||
    (phase === 'UPDATE' && current.state === 'QUARANTINED')
  )
    return null;
  throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
}
