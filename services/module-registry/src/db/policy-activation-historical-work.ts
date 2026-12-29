/** Reuse the approved policy after an authenticated native effect expired before
 * serving confirmation. This predicate grants no activation or serving authority.
 * The result owner already authenticated withdrawal ancestry before settlement.
 * Reuse checks its completed receipt and the unchanged acknowledged denial head.
 * Aliases `work` and `target` refer to the retained work and failed cohort row. */
export const historicalUnconfirmedWorkSql = `(
 work.state='COMPLETED' and work.last_error_code='PC-RUNTIME-3002'
 and work.execution_started_at is not null and work.execution_attempt_id is not null
 and work.runtime_configuration_input_id is not null
 and work.completed_at is not null and work.result_event_id is not null
 and exists(select 1 from control.runtime_activation_observation observation
  join control.runtime_target current_target on current_target.runtime_target_id=observation.runtime_target_id
   and current_target.participant_id=observation.participant_id and current_target.privacy_domain_id=observation.privacy_domain_id
  join control.runtime_configuration_generation native on native.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
   and native.participant_id=observation.participant_id and native.privacy_domain_id=observation.privacy_domain_id
  where observation.configuration_work_id=work.configuration_work_id
   and observation.participant_id=work.participant_id and observation.privacy_domain_id=work.privacy_domain_id
   and observation.operation_id=work.operation_id and observation.execution_attempt_id=work.execution_attempt_id
   and observation.runtime_target_id=work.runtime_target_id
   and observation.runtime_configuration_generation_id=work.runtime_configuration_generation_id
   and observation.generation_digest=work.generation_digest and observation.xds_version_digest=work.xds_version_digest
   and observation.activation_receipt_digest=work.result_receipt_digest
   and observation.capsule_digest=target.observed_generation_digest
   and observation.activation_receipt_digest=target.activation_receipt_digest
   and current_target.state='FAILED' and current_target.active_generation_digest=observation.capsule_digest
   and native.state='ACTIVE' and native.activated_at is not null)
 and (not exists(select 1 from control.runtime_target_disposition_admission admission
  where admission.participant_id=work.participant_id and admission.privacy_domain_id=work.privacy_domain_id
   and admission.runtime_target_id=work.runtime_target_id)
  or exists(select 1 from control.runtime_target_disposition_admission admission
   join control.runtime_target_disposition_delivery delivery using(participant_id,privacy_domain_id,runtime_target_id,revision)
   join control.runtime_target_disposition_acknowledgement ack using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest)
   where admission.participant_id=work.participant_id and admission.privacy_domain_id=work.privacy_domain_id
    and admission.runtime_target_id=work.runtime_target_id
    and admission.binding->>'action'='Withdraw'
    and admission.binding->'cause'=jsonb_build_object('kind','Activation','work_id',work.configuration_work_id::text,
     'operation_id',work.operation_id::text,'execution_attempt_id',null)
    and ack.claims->>'installed_state'='NewUseDenied'
    and delivery.claims=admission.binding||jsonb_build_object('committed_admission_digest',substring(admission.admission_digest from 8))
    and delivery.delivery_digest='sha256:'||encode(sha256(delivery.signed_delivery),'hex')
    and ack.acknowledgement_digest='sha256:'||encode(sha256(ack.signed_acknowledgement),'hex')
    and not exists(select 1 from control.runtime_target_disposition_admission later
     where later.participant_id=admission.participant_id and later.privacy_domain_id=admission.privacy_domain_id
      and later.runtime_target_id=admission.runtime_target_id and later.revision>admission.revision)
  ))
)`;
