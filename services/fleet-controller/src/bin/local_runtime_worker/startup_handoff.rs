//! Reconstruct only the never-published handoff of an expired, unconfirmed effect.
//! This supplies custody for withdrawal, never permission to resume serving.
use super::*;

/// Finish a completed effect's local cache suffix. The caller has locked and
/// checked its exact completed work/observation/current source. This does not
/// restore ADS or grant serving; expired custody still needs normal data refresh.
pub(super) async fn completed_manifest(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    plane: &RuntimePlane,
    target: &str,
    work_id: &str,
    expected: &Digest,
    observation: &Value,
) -> WorkerResult<Option<TargetBootstrapManifest>> {
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
        .map_err(|_| "completed bootstrap trust unavailable")?
        .verifier()
        .sec1_bytes();
    let previous = match fs::symlink_metadata(directory.join("bootstrap.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("completed bootstrap inaccessible".into()),
        Ok(_) => Some(read_target_bootstrap(&directory, &public)?),
    };
    if previous
        .as_ref()
        .is_some_and(|p| p.capsule_digest == *expected)
    {
        return Ok(previous);
    }
    let retained = retained_target::read_installed(config, target)
        .map_err(|_| "completed bootstrap native custody rejected")?;
    if retained
        .capsule
        .digest()
        .map_err(|_| "completed capsule rejected")?
        != *expected
        || observation
            .get("activationReceiptCoseHex")
            .and_then(Value::as_str)
            != Some(hex_bytes(&retained.activation_receipt).as_str())
    {
        return Err("completed bootstrap differs from recorded effect".into());
    }
    if let Some(prior) = &previous {
        if Some(&prior.capsule_digest) != retained.capsule.previous_capsule_digest.as_ref()
            || prior.suspended_for_work.as_deref() != Some(work_id)
            || prior.participant_id != config.participant_id
            || prior.privacy_domain_id != config.privacy_domain_id
            || prior.target_runtime_id != target
            || prior.authority_signer_id != config.worker_id
        {
            return Err("completed bootstrap predecessor changed".into());
        }
    }
    let mut manifest = retained.manifest;
    let binding = plane
        .disposition
        .as_ref()
        .ok_or("completed disposition unavailable")?
        .bootstrap_for_activation(&plane.target_identity(target)?, &retained.capsule)
        .await?;
    if binding.source.original_work_id != work_id {
        return Err("completed bootstrap original work rejected".into());
    }
    manifest.target_disposition = Some(binding);
    manifest.suspended_for_work = None;
    if let Some(previous) = previous {
        openpc_fleet_controller::runtime_target::preserve_reconstructed_target_restrictions(
            &mut manifest,
            &previous,
        )
        .map_err(|_| "completed bootstrap restrictions rejected")?;
    }
    record_bootstrap_source_restriction(
        tx,
        &plane.source_custody,
        &manifest,
        "prior-bootstrap-binding",
    )
    .await?;
    write_target_bootstrap(&directory, manifest.clone(), config.fleet_key)?;
    eprintln!(
        "{}",
        serde_json::json!({"event":"completed_effect_bootstrap_published",
        "workId":work_id,"targetId":target,"servingAuthorityFromHistory":false})
    );
    Ok(Some(manifest))
}

pub(super) async fn reconstruct(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    plane: &RuntimePlane,
) -> WorkerResult<TargetBootstrapManifest> {
    require_work_configuration(work, config)?;
    let target = work.target_id.as_deref().ok_or("startup target missing")?;
    let retained = retained_target::read_installed(config, target)
        .map_err(|_| "startup retained activation rejected")?;
    let actual = retained
        .capsule
        .digest()
        .map_err(|_| "startup capsule rejected")?;
    let now = now_ms()?.saturating_mul(1_000_000);
    if work.reconcile_only
        || work.execution_attempt_id.is_some()
        || work.predecessor_digest.as_ref() != Some(&actual)
        || retained.capsule.policy_bundle_digest != work.policy()?.generation_digest
        || now < retained.capsule.hard_expiry_ns
    {
        return Err("startup reconstruction requires expired unconfirmed predecessor".into());
    }
    let token = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "startup token trust unavailable")?
        .verifier()
        .verify_activation_token(&retained.activation_token)
        .map_err(|_| "startup token rejected")?;
    let receipt = RuntimeWireSigner::from_secret_bytes(config.agent_key)
        .map_err(|_| "startup receipt trust unavailable")?
        .verifier()
        .verify_receipt(&retained.activation_receipt)
        .map_err(|_| "startup receipt rejected")?;
    if token.target_runtime_id != target
        || token.desired_generation_digest != actual
        || token.expected_previous_generation_digest != retained.capsule.previous_capsule_digest
        || receipt.target_runtime_id != target
        || receipt.capsule_digest != actual
        || receipt.status != 1
        || receipt.reason_code != "ACTIVE_LOCAL"
        || receipt.signer_id != "openpc-local-agent-signer"
        || receipt.contract_set_manifest_digest != retained.capsule.contract_set_manifest_digest
        || receipt.complete_component_set_digest != retained.capsule.complete_component_set_digest
        || receipt.observed_at_ns < retained.capsule.not_before_ns
        || receipt.observed_at_ns >= retained.capsule.hard_expiry_ns
        || receipt.observed_at_ns < token.issued_at_ns
        || receipt.observed_at_ns >= token.expires_at_ns
    {
        return Err("startup original native receipt mismatch".into());
    }
    let binding = plane
        .disposition
        .as_ref()
        .ok_or("startup disposition unavailable")?
        .bootstrap_for_activation(&plane.target_identity(target)?, &retained.capsule)
        .await?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "startup custody transaction unavailable")?;
    set_context(&mut tx, config).await?;
    let observed = original_observation(
        &mut tx,
        config,
        work,
        &binding.source.original_work_id,
        &retained.capsule.capsule_id,
        &actual,
        &token,
    )
    .await?;
    let receipt_digest = Digest::of(
        canonical_bytes(&observed).map_err(|_| "startup observation encoding rejected")?,
    );
    if observed
        .get("activationReceiptCoseHex")
        .and_then(Value::as_str)
        != Some(hex_bytes(&retained.activation_receipt).as_str())
        || binding.source.original_operation_id.is_empty()
        || binding.source.xds_version_digest != token.xds_version_digest
    {
        return Err("startup retained receipt differs from observation".into());
    }
    // The digest is checked against both historical result and observation by
    // the selector; recompute it too, rather than trusting stored labels alone.
    let stored: String = sqlx::query_scalar("select result_receipt_digest from control.configuration_work where configuration_work_id=$1::text::uuid")
        .bind(&binding.source.original_work_id).fetch_one(&mut *tx).await
        .map_err(|_| "startup original result unavailable")?;
    if stored != format!("sha256:{}", receipt_digest.as_str()) {
        return Err("startup observation digest mismatch".into());
    }
    let mut manifest = retained.manifest;
    manifest.target_disposition = Some(binding);
    record_bootstrap_source_restriction(
        &mut tx,
        &plane.source_custody,
        &manifest,
        "prior-bootstrap-binding",
    )
    .await?;
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    // Never replace an invalid or concurrently-created bootstrap with recovery material.
    match fs::symlink_metadata(directory.join("bootstrap.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("startup bootstrap already present or inaccessible".into()),
    }
    write_target_bootstrap(&directory, manifest.clone(), config.fleet_key)?;
    tx.commit()
        .await
        .map_err(|_| "startup custody commit unavailable")?;
    eprintln!(
        "{}",
        serde_json::json!({"event":"expired_unconfirmed_bootstrap_reconstructed",
        "targetId":target,"workId":work.work_id,"servingRestored":false})
    );
    Ok(manifest)
}

async fn original_observation(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    work: &ClaimedWork,
    original: &str,
    capsule_id: &str,
    digest: &Digest,
    token: &openpc_runtime_agent::RuntimeActivationToken,
) -> WorkerResult<Value> {
    sqlx::query_scalar(r#"select o.activation_receipt
      from control.configuration_work fresh
      join control.runtime_target t on t.runtime_target_id=fresh.runtime_target_id
       and t.participant_id=fresh.participant_id and t.privacy_domain_id=fresh.privacy_domain_id
      join control.configuration_work old on old.runtime_target_id=t.runtime_target_id
       and old.participant_id=t.participant_id and old.privacy_domain_id=t.privacy_domain_id
      join control.runtime_configuration_input i on i.runtime_configuration_input_id=old.runtime_configuration_input_id
       and i.participant_id=old.participant_id and i.privacy_domain_id=old.privacy_domain_id
       and i.configuration_digest=decode(substring(old.configuration_digest from 8),'hex')
      join control.runtime_activation_observation o on o.configuration_work_id=old.configuration_work_id
       and o.operation_id=old.operation_id and o.execution_attempt_id=old.execution_attempt_id
       and o.participant_id=old.participant_id and o.privacy_domain_id=old.privacy_domain_id
       and o.runtime_target_id=old.runtime_target_id and o.runtime_configuration_generation_id=old.runtime_configuration_generation_id
       and o.generation_digest=old.generation_digest and o.xds_version_digest=old.xds_version_digest
       and o.activation_receipt_digest=old.result_receipt_digest
      join control.policy_activation_occurrence_target previous_target on previous_target.configuration_work_id=old.configuration_work_id
       and previous_target.participant_id=old.participant_id and previous_target.privacy_domain_id=old.privacy_domain_id
       and previous_target.observed_generation_digest=o.capsule_digest
       and previous_target.activation_receipt_digest=o.activation_receipt_digest
      join control.policy_activation_occurrence previous on previous.activation_occurrence_id=previous_target.activation_occurrence_id
      join control.policy_activation_occurrence_target current_target on current_target.configuration_work_id=fresh.configuration_work_id
       and current_target.participant_id=fresh.participant_id and current_target.privacy_domain_id=fresh.privacy_domain_id
      join control.policy_activation_occurrence current on current.activation_occurrence_id=current_target.activation_occurrence_id
       and current.policy_generation_id=previous.policy_generation_id
      where fresh.configuration_work_id=$1::text::uuid and fresh.state='LEASED' and fresh.lease_owner=$2
       and fresh.lease_until>clock_timestamp() and fresh.execution_started_at is null and fresh.execution_attempt_id is null
       and fresh.participant_id=$3::text::uuid and fresh.privacy_domain_id=$4::text::uuid
       and fresh.predecessor_digest=$5 and t.active_generation_digest=$5
       and t.state='STAGING' and t.desired_generation_digest=fresh.generation_digest
       and old.configuration_work_id=$6::text::uuid and old.state='COMPLETED' and old.last_error_code='PC-RUNTIME-3002'
       and old.execution_started_at is not null and old.completed_at is not null and old.result_event_id is not null
       and old.runtime_configuration_generation_id=$7::text::uuid and o.capsule_digest=$5
       and previous.activation_occurrence_id=$8::text::uuid and old.xds_version_digest=$9
       and previous.state='FAILED' and previous.matched_target_count=0 and previous.total_target_count=1
       and not exists(select 1 from control.runtime_target_disposition_admission d
        where d.participant_id=t.participant_id and d.privacy_domain_id=t.privacy_domain_id and d.runtime_target_id=t.runtime_target_id)
      for share of fresh,old,t,i,previous,current"#)
        .bind(&work.work_id).bind(&config.worker_id).bind(&work.participant_id).bind(&work.privacy_domain_id)
        .bind(format!("sha256:{}",digest.as_str())).bind(original).bind(capsule_id)
        .bind(&token.occurrence_id).bind(format!("sha256:{}",token.xds_version_digest.as_str()))
        .fetch_one(&mut **tx).await.map_err(|_| "startup original custody fence rejected".into())
}
