/** Current serving is not inferred here. This selects a governed successor's
 * predecessor only; Fleet must still produce fresh signed custody and ACK. */
export function ciglPublicationTargetPredicate(alias: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(alias)) throw new Error('invalid internal target alias');
  return `(
    (${alias}.state='ACTIVE_MATCHED' and ${alias}.active_generation_digest=${alias}.desired_generation_digest)
    or (${alias}.state='FAILED' and ${alias}.active_generation_digest is not null
      and (exists (
        select 1 from control.configuration_work failed
        join control.runtime_configuration_generation proposed
          on proposed.runtime_configuration_generation_id=failed.runtime_configuration_generation_id
          and proposed.participant_id=failed.participant_id and proposed.privacy_domain_id=failed.privacy_domain_id
        where failed.participant_id=${alias}.participant_id and failed.privacy_domain_id=${alias}.privacy_domain_id
          and failed.runtime_target_id=${alias}.runtime_target_id and failed.work_kind='RUNTIME_ACTIVATION'
          and failed.state='FAILED' and failed.generation_digest=${alias}.desired_generation_digest
          and failed.predecessor_digest=${alias}.active_generation_digest
          and proposed.cigl_profile_selection is not null
          and ((failed.execution_started_at is null and failed.execution_attempt_id is null)
            or (failed.execution_started_at is not null and failed.execution_attempt_id is not null
              and proposed.state='FAILED' and failed.completed_at is not null and failed.reconcile_after is null
              and failed.result_receipt_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(failed.result_receipt),'UTF8')),'hex')
              and failed.result_receipt->'custodyObservation'->>'effect'='NO_EFFECT'
              and failed.result_receipt->'custodyObservation'->>'executionAttemptId'=failed.execution_attempt_id::text
              and failed.result_receipt->'custodyObservation'->>'capsuleId'=proposed.runtime_configuration_generation_id::text
              and failed.result_receipt->'custodyObservation'->>'predecessorCapsuleDigest'=failed.predecessor_digest
              and openpc.runtime_activation_withdrawn(failed.runtime_target_id,failed.configuration_work_id,failed.operation_id)))
          and failed.lease_owner is null and failed.lease_until is null
          and not exists (select 1 from control.runtime_activation_observation effect
            where effect.participant_id=failed.participant_id and effect.privacy_domain_id=failed.privacy_domain_id
              and effect.configuration_work_id=failed.configuration_work_id)
      ) or (${alias}.active_generation_digest=${alias}.desired_generation_digest and exists (
        select 1 from control.configuration_work settled
        join lateral openpc.runtime_capsule_activation_source(${alias}.runtime_target_id,${alias}.active_generation_digest) source
          on source.original_work_id=settled.configuration_work_id
        where settled.runtime_target_id=${alias}.runtime_target_id and settled.participant_id=${alias}.participant_id
          and settled.privacy_domain_id=${alias}.privacy_domain_id and settled.state='COMPLETED'
          and settled.last_error_code='PC-RUNTIME-3002' and source.base_capsule_digest=${alias}.active_generation_digest
          and openpc.runtime_activation_withdrawn(${alias}.runtime_target_id,settled.configuration_work_id,settled.operation_id)
      )))
      and not exists (select 1 from control.configuration_work pending
        where pending.participant_id=${alias}.participant_id and pending.privacy_domain_id=${alias}.privacy_domain_id
          and pending.runtime_target_id=${alias}.runtime_target_id and pending.work_kind='RUNTIME_ACTIVATION'
          and pending.state in ('PENDING','LEASED','RECONCILING'))
      and exists (
        select 1 from control.runtime_activation_observation installed
        join control.configuration_work original
          on original.participant_id=installed.participant_id and original.privacy_domain_id=installed.privacy_domain_id
          and original.configuration_work_id=installed.configuration_work_id and original.operation_id=installed.operation_id
          and original.execution_attempt_id=installed.execution_attempt_id
          and original.runtime_target_id=installed.runtime_target_id
          and original.runtime_configuration_generation_id=installed.runtime_configuration_generation_id
          and original.generation_digest=installed.generation_digest
          and original.result_receipt_digest=installed.activation_receipt_digest
        where original.participant_id=${alias}.participant_id and original.privacy_domain_id=${alias}.privacy_domain_id
          and original.runtime_target_id=${alias}.runtime_target_id and original.state='COMPLETED'
          and original.execution_started_at is not null and original.execution_attempt_id is not null
          and installed.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(${alias}.runtime_target_id,${alias}.active_generation_digest))
      ))
  )`;
}

/** A failed desired generation never replaces the policy of its installed
 * predecessor. Derive that pin only from one completed, observed activation. */
export function ciglPublicationInstalledPolicyDigest(alias: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(alias)) throw new Error('invalid internal target alias');
  return `(case when ${alias}.state='FAILED' then (
    select case when count(*)=1 then min(active.policy_generation_digest) end
    from control.runtime_activation_observation installed
    join control.runtime_configuration_generation active
      on active.runtime_configuration_generation_id=installed.runtime_configuration_generation_id
      and active.participant_id=installed.participant_id and active.privacy_domain_id=installed.privacy_domain_id
      and active.runtime_target_id=installed.runtime_target_id and active.generation_digest=installed.generation_digest
    join control.configuration_work original
      on original.configuration_work_id=installed.configuration_work_id
      and original.participant_id=installed.participant_id and original.privacy_domain_id=installed.privacy_domain_id
      and original.operation_id=installed.operation_id and original.execution_attempt_id=installed.execution_attempt_id
      and original.runtime_configuration_generation_id=installed.runtime_configuration_generation_id
      and original.runtime_target_id=installed.runtime_target_id and original.generation_digest=installed.generation_digest
      and original.xds_version_digest=installed.xds_version_digest
      and original.result_receipt_digest=installed.activation_receipt_digest
    where installed.participant_id=${alias}.participant_id and installed.privacy_domain_id=${alias}.privacy_domain_id
      and installed.runtime_target_id=${alias}.runtime_target_id and installed.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(${alias}.runtime_target_id,${alias}.active_generation_digest))
      and active.state='ACTIVE' and original.work_kind='RUNTIME_ACTIVATION' and original.state='COMPLETED'
      and original.execution_started_at is not null and original.execution_attempt_id is not null
  ) else ${alias}.policy_generation_digest end)`;
}
