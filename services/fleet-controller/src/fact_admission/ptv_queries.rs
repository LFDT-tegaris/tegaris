//! Read only, scoped PTV admission inventory on the caller's transaction.
use sqlx::{Postgres, Transaction};

pub(super) async fn missing_references(
    tx: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
    references: serde_json::Value,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("select exists(select 1 from jsonb_array_elements($3::jsonb) entry
        where not exists(select 1 from control.fleet_fact_admission_inbox inbox
          join control.fleet_fact_admission_cursor cursor using(participant_id,privacy_domain_id,fact_type)
          where inbox.participant_id=$1::text::uuid and inbox.privacy_domain_id=$2::text::uuid
            and inbox.fact_type=$4 and inbox.fact_digest=entry->>'factDigest' and cursor.sequence>=inbox.sequence))")
        .bind(participant).bind(privacy).bind(references)
        .bind(openpc_fact_service::facts::FactType::TransactionVisibility.as_str())
        .fetch_one(&mut **tx).await
}
