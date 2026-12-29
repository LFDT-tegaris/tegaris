//! Read exact immutable old effect custody. No signing, mutation or new source admission.
use super::*;
use openpc_runtime_agent::target_disposition::HistoricalDataPredecessor;
impl TargetDispositionStore {
    pub(super) async fn historical_predecessor(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        binding: &serde_json::Value,
    ) -> Result<Option<HistoricalDataPredecessor>> {
        if binding["action"] != "ConfirmActivation"
            || binding["source"]["predecessor_capsule_digest"].is_null()
        {
            return Ok(None);
        }
        let row = sqlx::query(r#"select r.signed_capsule,r.activation_token,r.activation_receipt,r.lineage_cbor
          from control.runtime_target_disposition_admission previous
          join control.runtime_target_disposition_delivery delivery
            using(participant_id,privacy_domain_id,runtime_target_id,revision)
          join control.runtime_data_refresh_observation r
            on r.participant_id=previous.participant_id and r.privacy_domain_id=previous.privacy_domain_id
            and r.runtime_target_id=previous.runtime_target_id
            and r.original_work_id::text=previous.binding->'source'->>'original_work_id'
            and r.source_proof->'source'=previous.binding->'source'
          where previous.participant_id=openpc.current_participant_id()
            and previous.privacy_domain_id=openpc.current_privacy_domain_id()
            and previous.runtime_target_id=$1::text::uuid and previous.revision=$2
            and previous.binding->>'action'='Withdraw'
            and r.capsule_digest=$3 and delivery.delivery_digest=$4"#)
            .bind(binding["target"]["target_id"].as_str().ok_or_else(unavailable)?)
            .bind(binding["previous_revision"].as_i64().ok_or_else(unavailable)?)
            .bind(format!("sha256:{}",binding["source"]["predecessor_capsule_digest"].as_str().ok_or_else(unavailable)?))
            .bind(format!("sha256:{}",binding["previous_delivery_digest"].as_str().ok_or_else(unavailable)?))
            .fetch_optional(&mut **tx).await.map_err(database_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let proof = HistoricalDataPredecessor {
            signed_capsule: row.try_get("signed_capsule").map_err(database_error)?,
            activation_token: row.try_get("activation_token").map_err(database_error)?,
            activation_receipt: row.try_get("activation_receipt").map_err(database_error)?,
            lineage_cbor: row.try_get("lineage_cbor").map_err(database_error)?,
        };
        proof.validate_bounds().map_err(|_| unavailable())?;
        Ok(Some(proof))
    }
}
