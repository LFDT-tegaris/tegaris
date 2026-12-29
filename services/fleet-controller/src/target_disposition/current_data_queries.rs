use super::*;

/// Historical disposition classification, independent of current input import.
/// The caller authenticates native custody and rechecks this head under locks.
pub(super) async fn disposition_head(
    tx: &mut Transaction<'_, Postgres>,
    target: &str,
) -> Result<Option<serde_json::Value>> {
    sqlx::query_scalar(
        "select admission.binding from control.runtime_target_disposition_admission admission
         join control.runtime_target target using(participant_id,privacy_domain_id,runtime_target_id)
         where admission.participant_id=openpc.current_participant_id()
          and admission.privacy_domain_id=openpc.current_privacy_domain_id()
          and admission.runtime_target_id=$1::text::uuid and target.state='ACTIVE_MATCHED'
         order by admission.revision desc limit 1",
    )
    .bind(target)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)
}

pub(super) async fn serving_data_head(
    tx: &mut Transaction<'_, Postgres>,
    target: &str,
) -> Result<Option<serde_json::Value>> {
    // Qualify the JSON value: bare `binding` resolves to admission.binding in
    // this correlated subquery rather than to the resource iterator's row.
    sqlx::query_scalar(
        "select admission.binding from control.runtime_target_disposition_admission admission
         join control.runtime_target target using(participant_id,privacy_domain_id,runtime_target_id)
         where admission.participant_id=openpc.current_participant_id()
          and admission.privacy_domain_id=openpc.current_privacy_domain_id()
          and admission.runtime_target_id=$1::text::uuid and target.state='ACTIVE_MATCHED'
         order by admission.revision desc limit 1",
    ).bind(target).fetch_optional(&mut **tx).await.map_err(database_error)
}

pub(super) async fn require_installed_head(
    tx: &mut Transaction<'_, Postgres>,
    capsule: &openpc_runtime_agent::RuntimeCapsule,
    xds: &Digest,
) -> Result<()> {
    let row: Option<i32> = sqlx::query_scalar(
        "select 1 from control.runtime_target target
         where target.participant_id=openpc.current_participant_id() and target.privacy_domain_id=openpc.current_privacy_domain_id()
          and target.runtime_target_id=$1::text::uuid and target.state='ACTIVE_MATCHED'
          and target.active_generation_digest=$2 and target.desired_generation_digest=$2
          and target.xds_version_digest=$3 and target.policy_generation_digest=$4 FOR SHARE NOWAIT",
    ).bind(&capsule.target_runtime_id).bind(format!("sha256:{}",capsule.digest().map_err(|_| unavailable())?.as_str()))
        .bind(format!("sha256:{}",xds.as_str())).bind(format!("sha256:{}",capsule.policy_bundle_digest.as_str()))
        .fetch_optional(&mut **tx).await.map_err(database_error)?;
    if row.is_none() {
        return Err(unavailable());
    }
    Ok(())
}

pub(super) async fn transaction_id(tx: &mut Transaction<'_, Postgres>) -> Result<String> {
    sqlx::query_scalar("select pg_current_xact_id()::text")
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)
}

pub(super) async fn active_digest(
    tx: &mut Transaction<'_, Postgres>,
    target: &str,
) -> Result<String> {
    sqlx::query_scalar(
        "select active_generation_digest from control.runtime_target
         where participant_id=openpc.current_participant_id()
          and privacy_domain_id=openpc.current_privacy_domain_id()
          and runtime_target_id=$1::text::uuid and state='ACTIVE_MATCHED'
          and desired_generation_digest=active_generation_digest for share nowait",
    )
    .bind(target)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_error)
}
