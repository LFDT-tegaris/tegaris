import type { PoolClient } from 'pg';
import {
  activationRecoverySourceSchema,
  type ActivationRecoverySource,
} from '../policy-activation-recovery-contract.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { occurrenceRow, type ActivationScope } from './public-activation-store.js';
import { readActiveFoundationPolicy } from '../../../identity-service/src/domain/foundation-policy-store.js';
import { fenceActivationRecovery } from './policy-activation-recovery-fence.js';

/** A separate internal reader; historical custody must not weaken current input
 * inventory semantics. The caller owns the transaction and authority fences. */
export const activationRecoveryTargetsSql = `
 select jsonb_build_object(
   'targetId',target.runtime_target_id,'targetRevision',target.revision::text,
   'predecessorDigest',work.predecessor_digest,
   'workId',work.configuration_work_id,'originalOperationId',work.operation_id,
   'configurationDigest',work.configuration_digest,
   'generationId',generation.runtime_configuration_generation_id,
   'generationDigest',work.generation_digest,
   'originalInputId',work.runtime_configuration_input_id,
   'currentInputId',current_input.input_id,
   'failureEventId',failure.event_id,'failureDigest',work.result_receipt_digest,
   'previousAttemptCount',work.attempt_count,
   'withdrawalRevision',withdrawal.revision::text,
   'withdrawalDigest',withdrawal.admission_digest) as source
 from control.policy_activation_occurrence_target cohort
 join control.configuration_work work
   on work.participant_id=cohort.participant_id and work.privacy_domain_id=cohort.privacy_domain_id
   and work.configuration_work_id=cohort.configuration_work_id
   and work.runtime_target_id=cohort.runtime_target_id
 join control.runtime_target target
   on target.participant_id=work.participant_id and target.privacy_domain_id=work.privacy_domain_id
   and target.runtime_target_id=work.runtime_target_id
 join control.runtime_configuration_generation generation
   on generation.participant_id=work.participant_id and generation.privacy_domain_id=work.privacy_domain_id
   and generation.runtime_configuration_generation_id=work.runtime_configuration_generation_id
   and generation.runtime_configuration_generation_id=cohort.runtime_configuration_generation_id
   and generation.generation_digest=work.generation_digest
 join control.outbox_event failure
   on failure.participant_id=work.participant_id and failure.privacy_domain_id=work.privacy_domain_id
   and failure.event_id=work.result_event_id and failure.aggregate_id=work.resource_id
   and failure.event_type='runtime-target.activation-failed.v1'
   and failure.aggregate_type='runtime-targets'
   and failure.payload_digest=sha256(failure.payload_cbor)
   and work.result_receipt_digest='sha256:'||encode(failure.payload_digest,'hex')
   and octet_length(failure.cose_sign1)>0
 join lateral (
   select (array_agg(input.runtime_configuration_input_id order by input.runtime_configuration_input_id))[1] as input_id
   from control.runtime_configuration_input_current_metadata input
   where input.participant_id=work.participant_id and input.privacy_domain_id=work.privacy_domain_id
     and input.active and 'sha256:'||encode(input.configuration_digest,'hex')=work.configuration_digest
   having count(*)=1
 ) current_input on current_input.input_id is not null
 left join lateral (
   select head.* from control.runtime_target_disposition_admission head
   where head.participant_id=work.participant_id and head.privacy_domain_id=work.privacy_domain_id
     and head.runtime_target_id=work.runtime_target_id order by head.revision desc limit 1
 ) withdrawal on true
 where cohort.participant_id=$1 and cohort.privacy_domain_id=$2
   and cohort.activation_occurrence_id=$3 and cohort.phase='FORWARD' and cohort.state='FAILED'
   and target.state='FAILED' and generation.state='FAILED' and generation.activated_at is null
   and target.active_generation_digest is not distinct from work.predecessor_digest
   and target.desired_generation_digest=work.generation_digest
   and work.resource_id=work.runtime_target_id and work.work_kind='RUNTIME_ACTIVATION'
   and work.state='FAILED' and work.execution_started_at is null and work.execution_attempt_id is null
   and work.lease_owner is null and work.lease_until is null and work.completed_at is not null
   and work.result_receipt is not null
   and failure.payload_cbor=openpc.runtime_generation_retry_failure_payload(generation,work)
   and exists (select 1 from control.outbox_event original_event
     where original_event.participant_id=cohort.participant_id
       and original_event.privacy_domain_id=cohort.privacy_domain_id
       and original_event.aggregate_id=cohort.activation_occurrence_id
       and original_event.aggregate_type='policy-activation-occurrence'
       and original_event.webauthn_assertion_binding_digest is not null
       and original_event.cose_sign1=failure.cose_sign1)
   and work.policy_generation_digest=$4
   and not exists (select 1 from control.configuration_work other_work
     where other_work.participant_id=work.participant_id and other_work.privacy_domain_id=work.privacy_domain_id
       and other_work.runtime_target_id=work.runtime_target_id
       and other_work.configuration_work_id<>work.configuration_work_id
       and other_work.work_kind='RUNTIME_ACTIVATION' and other_work.state in ('PENDING','LEASED','RECONCILING'))
   and ((withdrawal.revision is null and work.predecessor_digest is null) or
     (withdrawal.binding->>'action'='Withdraw' and exists (
       select 1 from control.runtime_target_disposition_delivery delivery
       join control.runtime_target_disposition_acknowledgement ack
         using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest)
       where delivery.participant_id=withdrawal.participant_id
         and delivery.privacy_domain_id=withdrawal.privacy_domain_id
         and delivery.runtime_target_id=withdrawal.runtime_target_id and delivery.revision=withdrawal.revision
         and delivery.claims=withdrawal.binding||jsonb_build_object('committed_admission_digest',substring(withdrawal.admission_digest from 8))
         and delivery.delivery_digest='sha256:'||encode(sha256(delivery.signed_delivery),'hex')
         and ack.acknowledgement_digest='sha256:'||encode(sha256(ack.signed_acknowledgement),'hex')
         and ack.claims->>'installed_state'='NewUseDenied')))
   and not exists (select 1 from control.runtime_activation_observation observation
     where observation.configuration_work_id=work.configuration_work_id
       or observation.runtime_configuration_generation_id=work.runtime_configuration_generation_id)
   and not exists (select 1 from control.runtime_target_disposition_admission admission
     where admission.participant_id=work.participant_id and admission.privacy_domain_id=work.privacy_domain_id
       and admission.runtime_target_id=work.runtime_target_id
       and (admission.binding->'source'->>'original_work_id'=work.configuration_work_id::text
         or admission.binding->'source'->>'runtime_configuration_generation_id'=work.runtime_configuration_generation_id::text))
 order by target.runtime_target_id
 for update of cohort,work,target,generation`;

export async function readActivationRecoverySource(
  client: PoolClient,
  scope: ActivationScope,
  occurrenceId: string,
  foundationContext: { envelopeId: string; trustKeyFile: string },
): Promise<ActivationRecoverySource> {
  const foundation = await readActiveFoundationPolicy(client, {
    participantId: scope.participantId,
    ...foundationContext,
  });
  await fenceActivationRecovery(client, scope.participantId, scope.privacyDomainId, occurrenceId);
  const occurrence = await occurrenceRow(client, scope, occurrenceId, true);
  if (occurrence.state !== 'FAILED') throw new ContractError(policyErrors.invalidSemantics);
  const policyGenerationDigest = `sha256:${occurrence.targetGenerationDigest.toString('hex')}`;
  const selected = await client.query<{ source: unknown }>(activationRecoveryTargetsSql, [
    scope.participantId,
    scope.privacyDomainId,
    occurrenceId,
    policyGenerationDigest,
  ]);
  // No filtering a failed or ambiguous member out of the exact reviewed cohort.
  if (BigInt(selected.rows.length) !== BigInt(occurrence.totalTargetCount))
    throw new ContractError(policyErrors.invalidSemantics);
  const result = activationRecoverySourceSchema.safeParse({
    schemaVersion: '1.0',
    occurrenceId,
    targetRef: `urn:openpc:resource:${occurrenceId}`,
    expectedRevision: occurrence.revision,
    releaseBundleId: occurrence.releaseBundleId,
    policyGenerationDigest,
    exactCohortDigest: `sha256:${occurrence.exactCohortDigest.toString('hex')}`,
    foundationPolicyId: foundation.policyId,
    foundationRevision: String(foundation.policy.revision),
    foundationDigest: `sha256:${foundation.digest.toString('hex')}`,
    targets: selected.rows.map((row) => row.source),
  });
  if (!result.success) throw new ContractError(policyErrors.invalidSemantics);
  return result.data;
}
