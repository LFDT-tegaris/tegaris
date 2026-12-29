import type { PoolClient } from 'pg';
import { authorizeRuntimeArtifactRead } from '../../../../module-registry/src/db/runtime-artifact-materialization.js';
import { configurationCoreCommand } from '../core-command.js';
import { ConfigurationRepositoryError, type MutationContext } from '../persistence/types.js';
import type { ActivateCiglProfiles } from './activation-contract.js';

/** A current owned input is data, never approval or an activation result. This
 * fence runs inside the authenticated mutation, with target/source locks held. */
export async function fenceCiglConfigurationTransition(
  client: PoolClient,
  context: MutationContext,
  input: ActivateCiglProfiles,
) {
  const transition = input.configurationTransition;
  if (!transition) throw new ConfigurationRepositoryError('PC-DATA-6004');
  const addWriteRoute = input.policyRenewal !== undefined;
  const writeBudgetProviderId = transition.writeBudgetProviderId ?? null;
  if (addWriteRoute && writeBudgetProviderId)
    throw new ConfigurationRepositoryError('PC-DATA-6007');
  // Payload SELECT is intentionally withheld from the application role. Row
  // locking the base relation would require that withheld table privilege.
  // Reuse the scoped native owner, which locks every matching original (and
  // rejects concurrent change with 40001) without disclosing payload bytes.
  for (const configuration of [
    transition.expectedConfigurationDigest,
    transition.configurationDigest,
  ].sort())
    await client.query(
      'select openpc.lock_runtime_artifact_originals($1::uuid,$2::uuid,$3::bytea)',
      [
        context.authorization.participantId,
        context.authorization.privacyDomainId,
        Buffer.from(configuration.slice(7), 'hex'),
      ],
    );
  const selected = await client.query<{
    previous_input_id: string;
    next_input_id: string;
    provider_id: string;
    provider_digest: string;
  }>(
    `select previous_input.runtime_configuration_input_id::text previous_input_id,
       successor.runtime_configuration_input_id::text next_input_id,
       provider.provider_profile_id::text provider_id,provider.behavior_fingerprint provider_digest
     from control.runtime_target target
     join control.runtime_activation_observation observation
       on observation.runtime_target_id=target.runtime_target_id
      and observation.participant_id=target.participant_id and observation.privacy_domain_id=target.privacy_domain_id
      and observation.capsule_digest=(select base_capsule_digest from
        openpc.runtime_capsule_activation_source(target.runtime_target_id,target.active_generation_digest))
     join control.runtime_configuration_generation previous
       on previous.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
      and previous.participant_id=target.participant_id and previous.privacy_domain_id=target.privacy_domain_id
      and previous.generation_digest=observation.generation_digest and previous.state='ACTIVE'
     join control.configuration_work work on work.configuration_work_id=observation.configuration_work_id
      and work.participant_id=target.participant_id and work.privacy_domain_id=target.privacy_domain_id
      and work.runtime_configuration_generation_id=previous.runtime_configuration_generation_id
      and work.operation_id=observation.operation_id and work.execution_attempt_id=observation.execution_attempt_id
      and work.runtime_target_id=target.runtime_target_id and work.generation_digest=previous.generation_digest
      and work.result_receipt_digest=observation.activation_receipt_digest
      and work.work_kind='RUNTIME_ACTIVATION' and work.state='COMPLETED' and work.execution_started_at is not null
     join control.runtime_configuration_input previous_input
       on previous_input.participant_id=target.participant_id and previous_input.privacy_domain_id=target.privacy_domain_id
      and 'sha256:'||encode(previous_input.configuration_digest,'hex')=work.configuration_digest
     join control.runtime_configuration_input successor
       on successor.participant_id=target.participant_id and successor.privacy_domain_id=target.privacy_domain_id
      and successor.module_installation_id=previous_input.module_installation_id
     join control.runtime_configuration_input_current_metadata current_input
       on current_input.runtime_configuration_input_id=successor.runtime_configuration_input_id
      and current_input.participant_id=target.participant_id and current_input.privacy_domain_id=target.privacy_domain_id
     join control.provider_profile provider on
          ($11::boolean OR (provider.provider_profile_id=previous.provider_profile_id)<>($12::uuid IS NOT NULL))
      and exists(select 1 from jsonb_array_elements(successor.resource_bindings) b
       where b->>'kind'='ProviderProfile' and b->>'id'=provider.provider_profile_id::text
         and coalesce(b->>'idempotencyClass','GovernedWrite')='GovernedWrite')
      and not exists(select 1 from jsonb_array_elements(successor.resource_bindings) b
       where b->>'kind'='ProviderProfile' and not exists(select 1 from
         openpc.current_provider_evidence((b->>'id')::uuid,b->>'digest',$8)))
      and ($12::uuid IS NULL OR provider.provider_profile_id=$12::uuid)
      and provider.participant_id=target.participant_id and provider.privacy_domain_id=target.privacy_domain_id
      and provider.state in ('QUALIFIED','ACTIVE')
     join control.provider_probe_observation probe on probe.observation_id=provider.qualification_observation_id
      and probe.provider_profile_id=provider.provider_profile_id and probe.participant_id=provider.participant_id
      and probe.privacy_domain_id=provider.privacy_domain_id and probe.state='OBSERVED'
      and probe.input_digest=provider.behavior_fingerprint and probe.configuration_digest=$8
      AND provider.revision=probe.observed_revision+2 AND probe.valid_until>clock_timestamp()
      AND probe.observation->'read_block_authority' IS NOT DISTINCT FROM $10::jsonb
      AND probe.observation->'connection'->>'endpoint_content_digest' IS NOT NULL
      AND probe.observation->'connection'->>'configuration_digest' IS NOT NULL
      AND EXISTS(SELECT 1 FROM control.configuration_work qualification
       WHERE qualification.resource_id=provider.provider_profile_id AND qualification.participant_id=provider.participant_id
        AND qualification.privacy_domain_id=provider.privacy_domain_id AND qualification.work_kind='PROVIDER_QUALIFICATION'
        AND qualification.state='COMPLETED' AND qualification.result_receipt->>'artifactDigest'=provider.behavior_fingerprint
        AND qualification.result_receipt->>'liveObservationId'=probe.observation_id::text
        AND qualification.result_receipt->>'liveObservationDigest'=probe.observation_digest
        AND qualification.result_receipt->'liveObservation'=probe.observation)
      AND EXISTS(SELECT 1 FROM control.provider_probe_observation historical_probe
       WHERE historical_probe.provider_profile_id=previous.provider_profile_id
        AND historical_probe.participant_id=provider.participant_id AND historical_probe.privacy_domain_id=provider.privacy_domain_id
        AND historical_probe.state='OBSERVED' AND historical_probe.configuration_digest=work.configuration_digest
        AND previous_input.resource_bindings @> jsonb_build_array(jsonb_build_object('kind','ProviderProfile',
          'id',previous.provider_profile_id::text,'digest',historical_probe.input_digest,'chainId',provider.chain_id))
        AND historical_probe.observation->'connection'->'endpoint_id'=probe.observation->'connection'->'endpoint_id'
        AND historical_probe.observation->'connection'->'endpoint_content_digest'=probe.observation->'connection'->'endpoint_content_digest'
        AND CASE WHEN $11::boolean OR $12::uuid IS NOT NULL THEN
          historical_probe.observation->'read_block_authority' IS NOT DISTINCT FROM probe.observation->'read_block_authority'
        ELSE historical_probe.observation->'connection'->'provider_id'=probe.observation->'connection'->'provider_id'
          AND historical_probe.observation->'connection'->'configuration_digest'=probe.observation->'connection'->'configuration_digest' END)
     where target.runtime_target_id=$1 and target.participant_id=$2 and target.privacy_domain_id=$3
      and openpc.cigl_activation_revision_matches(target.runtime_target_id,$5,$4::bigint,target.active_generation_digest,target.revision)
      and work.configuration_digest=$6 and successor.runtime_configuration_input_id=$7
      and 'sha256:'||encode(successor.configuration_digest,'hex')=$8
      and previous.cigl_profile_selection is not null
      and previous.cigl_profile_selection->'profiles'=$9::jsonb
      and successor.resource_bindings @> jsonb_build_array(jsonb_build_object(
        'kind','ProviderProfile','id',provider.provider_profile_id::text,'digest',provider.behavior_fingerprint,'chainId',provider.chain_id))
     for share of provider`,
    [
      context.resourceId,
      context.authorization.participantId,
      context.authorization.privacyDomainId,
      input.expectedRevision,
      input.expectedGenerationDigest,
      transition.expectedConfigurationDigest,
      transition.configurationInputId,
      transition.configurationDigest,
      JSON.stringify(input.profiles),
      transition.readBlockAuthority === undefined
        ? null
        : JSON.stringify(transition.readBlockAuthority),
      addWriteRoute,
      writeBudgetProviderId,
    ],
  );
  const source = selected.rows[0];
  if (selected.rowCount !== 1 || !source) throw new ConfigurationRepositoryError('PC-DATA-6007');
  for (const inputId of [source.previous_input_id, source.next_input_id])
    await authorizeRuntimeArtifactRead(client, inputId);
  const payload = await client.query<{ previous_cbor: Buffer; next_cbor: Buffer }>(
    `select openpc.runtime_artifact_input_payload($1::uuid) previous_cbor,
      openpc.runtime_artifact_input_payload($2::uuid) next_cbor`,
    [source.previous_input_id, source.next_input_id],
  );
  const bytes = payload.rows[0];
  if (
    payload.rowCount !== 1 ||
    !bytes ||
    !Buffer.isBuffer(bytes.previous_cbor) ||
    !Buffer.isBuffer(bytes.next_cbor)
  )
    throw new ConfigurationRepositoryError('PC-DATA-6007');
  const result = configurationCoreCommand('VALIDATE_CIGL_CONFIGURATION_TRANSITION', {
    previousConfigurationCbor: [...bytes.previous_cbor],
    previousConfigurationDigest: transition.expectedConfigurationDigest.slice(7),
    configurationCbor: [...bytes.next_cbor],
    configurationDigest: transition.configurationDigest.slice(7),
    providerResourceId: source.provider_id,
    providerArtifactDigest: source.provider_digest.slice(7),
    addWriteRoute,
    ...(writeBudgetProviderId && { writeBudgetTransition: true }),
  });
  if (
    typeof result !== 'object' ||
    result === null ||
    Array.isArray(result) ||
    Object.keys(result).length !== 2 ||
    !('identity' in result) ||
    result.identity !== 'PC-CIGL-CONFIGURATION-TRANSITION-1' ||
    !('authority' in result) ||
    result.authority !== 'NONE'
  )
    throw new ConfigurationRepositoryError('PC-DATA-6007');
}
