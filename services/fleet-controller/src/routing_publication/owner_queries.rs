//! Parameterized current qualification reads under the publication transaction.
use super::*;

/// Recheck every signed connection owner on retained reads, including the read
/// profile of a mixed target. The table's primary-provider FK covers only writes.
pub(super) async fn require_current_certifications(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    generation_id: &str,
    certification: &ProviderCertificationSource,
    now_ns: u64,
) -> Result<(), String> {
    for item in &certification.certifications {
        sqlx::query(r#"select p.provider_profile_id
            from control.runtime_configuration_generation g
            join control.configuration_work w on w.runtime_configuration_generation_id=g.runtime_configuration_generation_id
              and w.participant_id=g.participant_id and w.privacy_domain_id=g.privacy_domain_id
              and w.work_kind='RUNTIME_ACTIVATION' and w.state in ('LEASED','RECONCILING','COMPLETED')
            join control.provider_profile p on p.participant_id=g.participant_id and p.privacy_domain_id=g.privacy_domain_id
            cross join lateral openpc.current_provider_evidence(
              p.provider_profile_id,p.behavior_fingerprint,w.configuration_digest) e
            where g.runtime_configuration_generation_id=$1::text::uuid
              and p.provider_profile_id=$2::text::uuid and p.behavior_fingerprint=$3
              and e.valid_until>=to_timestamp($4::double precision/1000000000.0)
              and e.evidence->'connection'->>'configuration_digest'=$5"#)
            .bind(generation_id).bind(&item.provider_profile_id)
            .bind(stored_digest(&item.provider_artifact_digest)).bind(item.valid_until_ns.max(now_ns) as f64)
            .bind(item.connection_configuration_digest.as_str())
            .fetch_one(&mut **tx).await.map_err(|_| "signed provider qualification withdrawn")?;
    }
    Ok(())
}
pub(super) async fn current_owner_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    input: &GovernedRoutingPublicationInput,
    participant: &str,
    privacy: &str,
    worker: &str,
    provider_override: Option<&str>,
    now_ns: u64,
) -> Result<sqlx::postgres::PgRow, String> {
    sqlx::query(
            r#"select p.provider_profile_id::text,p.chain_id provider_chain_id,
              p.revision::bigint provider_revision,
              e.evidence_id::text observation_id,e.evidence_digest observation_digest,
              floor(extract(epoch from e.valid_until)*1000)::bigint observation_valid_until_ms,
              e.evidence observation,q.result_receipt,
              (select risk_class from control.action_intent
                where action_intent_id='ACT-RUNTIME_READ_RPC-V1'
                  and resource_type='runtime-rpc' and operation_class='READ'
                  and risk_class='LOW' and maker_checker_required=false
                  and step_up_required=false and idempotency_required=false
                  and existence_disclosure='NONE'
                  and payload_disclosure='AUTHORIZED_MINIMAL'
                  and evidence_class='READ_RUNTIME_RPC') risk_class,
              (select risk_class from control.action_intent
                where action_intent_id='ACT-DEPLOYMENT_SUBMISSIONS_CREATE_RESOURCE-V1'
                  and resource_type='deployment-submission' and operation_class='CREATE'
                  and risk_class='HIGH' and maker_checker_required=true
                  and step_up_required=true and idempotency_required=true
                  and evidence_class='DEPLOYMENT_SUBMISSION') deployment_risk_class
            from control.runtime_configuration_generation g
            join control.configuration_work w
              on w.runtime_configuration_generation_id=g.runtime_configuration_generation_id
             and w.participant_id=g.participant_id and w.privacy_domain_id=g.privacy_domain_id
            join control.runtime_target t on t.runtime_target_id=g.runtime_target_id
             and t.participant_id=g.participant_id and t.privacy_domain_id=g.privacy_domain_id
            join control.provider_profile p on p.provider_profile_id=coalesce($10::text::uuid,g.provider_profile_id)
             and p.participant_id=g.participant_id and p.privacy_domain_id=g.privacy_domain_id
            cross join lateral openpc.current_provider_evidence(
              p.provider_profile_id,p.behavior_fingerprint,w.configuration_digest) e
            join control.provider_probe_observation o on o.observation_id=p.qualification_observation_id
             and o.provider_profile_id=p.provider_profile_id and o.participant_id=p.participant_id
             and o.privacy_domain_id=p.privacy_domain_id
            join control.configuration_work q on q.resource_id=p.provider_profile_id
             and q.participant_id=p.participant_id and q.privacy_domain_id=p.privacy_domain_id
             and q.work_kind='PROVIDER_QUALIFICATION' and q.state='COMPLETED' and q.configuration_digest=w.configuration_digest
            where g.runtime_configuration_generation_id=$1::text::uuid
              and g.runtime_target_id=$2::text::uuid and g.participant_id=$3::text::uuid
              and g.privacy_domain_id=$4::text::uuid and g.state in ('ACTIVATING','ACTIVE')
              and g.generation_digest=$5 and g.policy_generation_digest=$6
              and w.configuration_work_id=$7::text::uuid and w.work_kind='RUNTIME_ACTIVATION'
              and w.state in ('LEASED','RECONCILING','COMPLETED')
              and (w.state<>'LEASED' or w.lease_owner=$8)
              and p.state in ('QUALIFIED','ACTIVE') and p.revision=o.observed_revision+2
              and o.state='OBSERVED' and o.input_digest=p.behavior_fingerprint
              and o.observation_id::text=q.result_receipt->>'liveObservationId'
              and o.observation_digest=q.result_receipt->>'liveObservationDigest'
              and o.observation=q.result_receipt->'liveObservation'
              and q.result_receipt->>'artifactDigest'=p.behavior_fingerprint
              and e.valid_until>to_timestamp($9::double precision/1000000000.0)
              and (t.desired_generation_digest=g.generation_digest
                or t.active_generation_digest=g.generation_digest)
            for share of g,w,t,p,o,q"#,
        )
        .bind(&input.runtime_configuration_generation_id)
        .bind(&input.runtime_target_id)
        .bind(participant)
        .bind(privacy)
        .bind(stored_digest(&input.generation_digest))
        .bind(stored_digest(&input.policy_generation_digest))
        .bind(&input.configuration_work_id)
        .bind(worker)
        .bind(now_ns as f64)
        .bind(provider_override)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| "current routing owners unavailable".to_owned())
}
