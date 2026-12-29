//! Read the exact installed refresh's sequence, not a maximum over unrelated
//! preparations. Refreshes and policy changes share one native capsule order.
use sqlx::{Postgres, Transaction};

pub(super) async fn installed_floor(
    transaction: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
    target: &str,
    predecessor: &str,
    completed_floor: i64,
) -> Result<i64, String> {
    let refreshed: Option<i64> = sqlx::query_scalar(
        "select r.capsule_generation::bigint
         from control.runtime_data_refresh_observation r
         join control.runtime_target t using(participant_id,privacy_domain_id,runtime_target_id)
         join control.configuration_work original on original.configuration_work_id=r.original_work_id
          and original.participant_id=r.participant_id and original.privacy_domain_id=r.privacy_domain_id
          and original.runtime_target_id=r.runtime_target_id
         where r.participant_id=$1::text::uuid and r.privacy_domain_id=$2::text::uuid
          and r.runtime_target_id=$3::text::uuid and r.capsule_digest=$4
          and t.active_generation_digest=r.capsule_digest and t.xds_version_digest=r.xds_version_digest
          and original.state='COMPLETED' and original.work_kind='RUNTIME_ACTIVATION'
          and r.source_proof->'source'->>'original_work_id'=original.configuration_work_id::text",
    )
    .bind(participant)
    .bind(privacy)
    .bind(target)
    .bind(predecessor)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| "installed activation sequence unavailable".to_owned())?;
    let floor = completed_floor.max(refreshed.unwrap_or(0));
    if floor < 0 {
        return Err("installed activation sequence invalid".into());
    }
    Ok(floor)
}
