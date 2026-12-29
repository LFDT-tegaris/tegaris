import type { PoolClient } from 'pg';
import { z } from 'zod';
import { ContractError } from '../domain/errors.js';
import { pcCbor1 } from '../domain/digest.js';
import type { DeploymentSimulationContext } from '../domain/policy-semantics.js';

const targetUrn =
  /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const artifactBytes = z.array(z.number().int().min(0).max(255)).min(1).max(1_048_576);

/** The caller holds the Participant UPDATE authority fence before graph reads.
 * A prior compatible target configuration supplies provider qualification for
 * prospective simulation; the candidate policy need not already be installed.
 * This result must never be used as native serving authorization. */
export async function readDeploymentSimulationContext(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  runtimeTargetId: string,
): Promise<DeploymentSimulationContext> {
  if (!targetUrn.test(runtimeTargetId)) throw new ContractError('PC-POLICY-2003');
  const selected = await client.query<{
    targetId: string;
    targetRevision: string;
    configurationId: string;
    configurationDigest: string;
    policyGenerationDigest: string;
    providerId: string;
    providerRevision: string;
    observationId: string;
    observationDigest: string;
    validUntil: string;
    artifactCbor: unknown;
    artifactDigest: string;
    riskClass: 'HIGH';
  }>(
    `select target.runtime_target_id::text as "targetId",target.revision::text as "targetRevision",
       generation.runtime_configuration_generation_id::text as "configurationId",
       generation.generation_digest as "configurationDigest",
       generation.policy_generation_digest as "policyGenerationDigest",
       provider.provider_profile_id::text as "providerId",provider.revision::text as "providerRevision",
       observation.observation_id::text as "observationId",observation.observation_digest as "observationDigest",
       observation.valid_until::text as "validUntil",qualification.result_receipt->'artifactCbor' as "artifactCbor",
       qualification.result_receipt->>'artifactDigest' as "artifactDigest",action.risk_class as "riskClass"
     from control.runtime_target target
     join control.runtime_configuration_generation generation
       on generation.runtime_target_id=target.runtime_target_id and generation.participant_id=target.participant_id
       and generation.privacy_domain_id=target.privacy_domain_id and generation.state='ACTIVE'
       and generation.policy_generation_digest=target.policy_generation_digest
     join control.runtime_activation_observation activation
       on activation.runtime_configuration_generation_id=generation.runtime_configuration_generation_id
       and activation.runtime_target_id=target.runtime_target_id and activation.participant_id=target.participant_id
       and activation.privacy_domain_id=target.privacy_domain_id and activation.generation_digest=generation.generation_digest
       and activation.capsule_digest=target.active_generation_digest
     join control.configuration_work installation on installation.configuration_work_id=activation.configuration_work_id
       and installation.runtime_target_id=target.runtime_target_id and installation.participant_id=target.participant_id
       and installation.privacy_domain_id=target.privacy_domain_id and installation.work_kind='RUNTIME_ACTIVATION'
       and installation.state='COMPLETED'
     join control.provider_profile provider on provider.provider_profile_id=generation.provider_profile_id
       and provider.participant_id=target.participant_id and provider.privacy_domain_id=target.privacy_domain_id
     join control.provider_probe_observation observation on observation.observation_id=provider.qualification_observation_id
       and observation.provider_profile_id=provider.provider_profile_id and observation.participant_id=target.participant_id
       and observation.privacy_domain_id=target.privacy_domain_id
     join control.configuration_work qualification on qualification.resource_id=provider.provider_profile_id
       and qualification.participant_id=target.participant_id and qualification.privacy_domain_id=target.privacy_domain_id
       and qualification.work_kind='PROVIDER_QUALIFICATION' and qualification.state='COMPLETED'
       and qualification.result_receipt->>'liveObservationId'=observation.observation_id::text
       and qualification.result_receipt->>'liveObservationDigest'=observation.observation_digest
       and qualification.result_receipt->'liveObservation'=observation.observation
       and qualification.result_receipt->>'artifactDigest'=provider.behavior_fingerprint
     join control.action_intent action on action.action_intent_id='ACT-DEPLOYMENT_SUBMISSIONS_CREATE_RESOURCE-V1'
       and action.resource_type='deployment-submission' and action.operation_class='CREATE'
       and action.risk_class='HIGH' and action.maker_checker_required and action.step_up_required
       and action.idempotency_required and action.evidence_class='DEPLOYMENT_SUBMISSION'
     where target.runtime_target_id=$3 and target.participant_id=$1 and target.privacy_domain_id=$2
       and target.state='ACTIVE_MATCHED' and provider.state in ('QUALIFIED','ACTIVE')
       and provider.revision=observation.observed_revision+2 and observation.state='OBSERVED'
       and observation.input_digest=provider.behavior_fingerprint and observation.valid_until>clock_timestamp()
     for share of target,generation,installation,provider,qualification`,
    [participantId, privacyDomainId, runtimeTargetId.slice('urn:openpc:resource:'.length)],
  );
  const row = selected.rows[0];
  if (
    selected.rowCount !== 1 ||
    !row ||
    row.riskClass !== 'HIGH' ||
    !artifactBytes.safeParse(row.artifactCbor).success ||
    !/^sha256:[0-9a-f]{64}$/u.test(row.artifactDigest)
  )
    throw new ContractError('PC-POLICY-2003', 'deployment simulation context unavailable');
  return {
    mode: 'PROSPECTIVE_SIMULATION',
    runtimeTargetId: row.targetId,
    sourceDigest: pcCbor1(row).digest.toString('hex'),
    riskClass: row.riskClass,
    providerArtifactCbor: artifactBytes.parse(row.artifactCbor),
    providerArtifactDigest: row.artifactDigest,
  };
}
