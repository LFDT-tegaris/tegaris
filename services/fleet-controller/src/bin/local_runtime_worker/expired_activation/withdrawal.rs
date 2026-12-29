//! Authenticate the retained denial before recording a historical expired effect.
use super::*;
use openpc_runtime_agent::target_disposition::RetainedDispositionCustody;
use pc_runtime_types::target_disposition::{
    TargetDispositionAction, TargetDispositionCause, TargetDispositionInstalledState,
    TargetDispositionVerifier,
};

pub(super) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    work: &ClaimedWork,
    native: Option<&RetainedDispositionCustody>,
    pending: Option<&(i64, String)>,
) -> WorkerResult<()> {
    let row = sqlx::query(r#"select a.binding,a.admission_digest,a.revision::text revision,
      d.signed_delivery,k.signed_acknowledgement,
      (('sha256:'||(a.binding->'source'->>'capsule_digest'))=$4 OR EXISTS(
       select 1 from control.runtime_data_refresh_observation r
       join control.runtime_target t using(participant_id,privacy_domain_id,runtime_target_id)
       where r.participant_id=a.participant_id and r.privacy_domain_id=a.privacy_domain_id
        and r.runtime_target_id=a.runtime_target_id and r.capsule_digest=$4
        and t.active_generation_digest=r.capsule_digest and t.xds_version_digest=r.xds_version_digest
        and r.original_work_id::text=a.binding->'source'->>'original_work_id'
        and r.source_proof->'source'=a.binding->'source')) ancestry
      from control.runtime_target_disposition_admission a
      left join control.runtime_target_disposition_delivery d using(participant_id,privacy_domain_id,runtime_target_id,revision)
      left join control.runtime_target_disposition_acknowledgement k using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest)
      where a.participant_id=$1::text::uuid and a.privacy_domain_id=$2::text::uuid
       and a.runtime_target_id=$3::text::uuid and ($5::bigint is null or a.revision=$5-1)
       order by a.revision desc limit 1"#)
      .bind(&work.participant_id).bind(&work.privacy_domain_id).bind(&work.target_id)
      .bind(work.predecessor_digest.as_ref().map(|d|format!("sha256:{}",d.as_str())))
      .bind(pending.map(|(revision, _)| *revision))
      .fetch_optional(&mut **tx).await.map_err(|_| "expired withdrawal head unavailable")?;
    let Some(row) = row else {
        return if native.is_none() {
            Ok(())
        } else {
            Err("expired withdrawal head missing".into())
        };
    };
    let native = native.ok_or("expired native withdrawal missing")?;
    let wire: pc_runtime_types::SignedEnvelope<
        pc_runtime_types::target_disposition::TargetDispositionDelivery,
    > = serde_json::from_slice(native.signed_delivery())
        .map_err(|_| "expired withdrawal encoding rejected")?;
    let verifier = TargetDispositionVerifier::from_host_keys(
        wire.claims.target.clone(),
        &PurposeSigner::from_secret_bytes(
            pc_runtime_types::target_disposition::TARGET_DISPOSITION_DELIVERY_PURPOSE,
            config.fleet_key,
        )
        .map_err(|_| "expired withdrawal trust rejected")?
        .verifier()
        .sec1_bytes(),
        &PurposeSigner::from_secret_bytes(
            pc_runtime_types::target_disposition::TARGET_DISPOSITION_ACK_PURPOSE,
            config.agent_key,
        )
        .map_err(|_| "expired withdrawal ACK trust rejected")?
        .verifier()
        .sec1_bytes(),
    )
    .map_err(|_| "expired withdrawal verifier rejected")?;
    let delivery = verifier
        .verify_delivery(native.signed_delivery(), native.source())
        .map_err(|_| "expired withdrawal signature rejected")?;
    let ack = verifier
        .verify_acknowledgement(native.signed_acknowledgement(), &delivery)
        .map_err(|_| "expired withdrawal acknowledgement rejected")?;
    let claims = delivery.claims();
    let mut stored: Value = row
        .try_get("binding")
        .map_err(|_| "expired withdrawal binding unavailable")?;
    let digest: String = row
        .try_get("admission_digest")
        .map_err(|_| "expired withdrawal digest unavailable")?;
    stored
        .as_object_mut()
        .ok_or("expired withdrawal binding rejected")?
        .insert(
            "committed_admission_digest".into(),
            serde_json::to_value(&claims.committed_admission_digest)
                .map_err(|_| "expired withdrawal digest rejected")?,
        );
    // A poll may have recorded the unsigned head as a replay floor. Only
    // the signed denial remains installed, and both copies must match.
    let observed_pending = pending.is_some_and(|(revision, digest)| {
        u64::try_from(*revision).ok() == Some(native.observed_revision())
            && *digest == format!("sha256:{}", native.observed_admission_digest().as_str())
    });
    if claims.action != TargetDispositionAction::Withdraw
        || claims.target.participant_id != work.participant_id
        || claims.target.privacy_domain_id != work.privacy_domain_id
        || Some(&claims.target.target_id) != work.target_id.as_ref()
        || !matches!(&claims.cause,TargetDispositionCause::Activation{work_id,operation_id,execution_attempt_id:None}
            | TargetDispositionCause::UnsignedWithdrawalRecovery{work_id,operation_id,..}
            | TargetDispositionCause::UndeliveredConfirmationRecovery{work_id,operation_id,..}
            if work_id==&work.work_id && operation_id==&work.operation_id)
        || ack.claims().installed_state != TargetDispositionInstalledState::NewUseDenied
        || ack.claims().journal_sequence != native.journal_sequence()
        || (!observed_pending && (claims.revision != native.observed_revision()
            || claims.committed_admission_digest != *native.observed_admission_digest()))
        || digest != format!("sha256:{}",claims.committed_admission_digest.as_str())
        || row.try_get::<String,_>("revision").map_err(|_| "expired withdrawal revision rejected")? != claims.revision.to_string()
        || !row.try_get::<bool,_>("ancestry").map_err(|_| "expired withdrawal ancestry rejected")?
        || serde_json::from_value::<pc_runtime_types::target_disposition::TargetDispositionDelivery>(stored)
            .map_err(|_| "expired withdrawal claims rejected")? != *claims
        || row.try_get::<Vec<u8>,_>("signed_delivery").map_err(|_| "expired withdrawal delivery missing")? != native.signed_delivery()
        || row.try_get::<Vec<u8>,_>("signed_acknowledgement").map_err(|_| "expired withdrawal ACK missing")? != native.signed_acknowledgement()
    {
        return Err("expired withdrawal custody mismatch".into());
    }
    Ok(())
}
