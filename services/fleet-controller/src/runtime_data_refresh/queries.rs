//! Scoped observation persistence on the existing caller-owned transaction.
//! The table guard locks current sources and atomically projects predecessor CAS.
use super::VerifiedDataRefreshEffect;
use openpc_runtime_agent::{RuntimeWireVerifier, data_refresh::DataRefreshLineage};
use pc_runtime_types::Digest;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

pub struct RetainedDataRefresh {
    pub effect: VerifiedDataRefreshEffect,
    pub original_work_id: Uuid,
    pub ptv_index_digest: Option<Digest>,
    /// Historical fence evidence only. A fresh read must reacquire current
    /// sources; this stored proof cannot renew itself or provide serving authority.
    pub source_proof: serde_json::Value,
}

pub async fn load_current_observation(
    tx: &mut Transaction<'_, Postgres>,
    participant: Uuid,
    privacy: Uuid,
    target: Uuid,
    fleet: &RuntimeWireVerifier,
    agent: &RuntimeWireVerifier,
    agent_signer: &str,
) -> Result<Option<RetainedDataRefresh>, String> {
    let row = sqlx::query(
        "select r.*,r.capsule_generation::text as generation_text,r.capsule_valid_until_ns::text as expiry_text
         from control.runtime_data_refresh_observation r
         join control.runtime_target t using(participant_id,privacy_domain_id,runtime_target_id)
         join control.configuration_work w on w.configuration_work_id=r.original_work_id
          and w.participant_id=r.participant_id and w.privacy_domain_id=r.privacy_domain_id
          and w.runtime_target_id=r.runtime_target_id and w.work_kind='RUNTIME_ACTIVATION'
          and w.state='COMPLETED' and w.policy_generation_digest=t.policy_generation_digest
         where r.participant_id=$1 and r.privacy_domain_id=$2 and r.runtime_target_id=$3
          and t.state='ACTIVE_MATCHED' and t.active_generation_digest=r.capsule_digest
          and t.desired_generation_digest=r.capsule_digest and t.xds_version_digest=r.xds_version_digest",
    ).bind(participant).bind(privacy).bind(target)
        .fetch_optional(&mut **tx).await.map_err(|error| {crate::target_disposition::report_database_failure("observation_read",&error); "data refresh observation unavailable"})?;
    let Some(row) = row else { return Ok(None) };
    let read = || -> Result<RetainedDataRefresh, String> {
        let rejected = |_| "data refresh observation custody rejected".to_owned();
        let digest = |name| -> Result<Digest, String> {
            let value: String = row.try_get(name).map_err(rejected)?;
            Digest::parse(
                value
                    .strip_prefix("sha256:")
                    .ok_or("data refresh digest rejected")?,
            )
            .map_err(|_| "data refresh digest rejected".into())
        };
        let bytes: Vec<u8> = row.try_get("lineage_cbor").map_err(rejected)?;
        let lineage: DataRefreshLineage = ciborium::de::from_reader(bytes.as_slice())
            .map_err(|_| "data refresh lineage rejected")?;
        if pc_policy_core::pc_cbor_1(&lineage) != bytes {
            return Err("data refresh lineage encoding rejected".into());
        }
        let effect = VerifiedDataRefreshEffect::verify(
            fleet,
            agent,
            agent_signer,
            &digest("predecessor_digest")?,
            &digest("xds_version_digest")?,
            row.try_get("signed_capsule").map_err(rejected)?,
            row.try_get("activation_token").map_err(rejected)?,
            row.try_get("activation_receipt").map_err(rejected)?,
            lineage,
        )
        .map_err(|_| "data refresh native effect rejected")?;
        let identity: Vec<u8> = row.try_get("identity_manifest_digest").map_err(rejected)?;
        let ptv: Option<Vec<u8>> = row.try_get("ptv_index_digest").map_err(rejected)?;
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let ptv_index_digest = ptv
            .map(|bytes| Digest::parse(hex(&bytes)))
            .transpose()
            .map_err(|_| "data refresh index rejected")?;
        let capsule = effect.capsule();
        if capsule.capsule_id
            != row
                .try_get::<Uuid, _>("runtime_data_refresh_id")
                .map_err(rejected)?
                .to_string()
            || capsule.generation.to_string()
                != row
                    .try_get::<String, _>("generation_text")
                    .map_err(rejected)?
            || capsule.hard_expiry_ns.to_string()
                != row.try_get::<String, _>("expiry_text").map_err(rejected)?
            || capsule.target_runtime_id != target.to_string()
            || capsule
                .digest()
                .map_err(|_| "data refresh capsule rejected")?
                != digest("capsule_digest")?
            || capsule.identity_snapshot_manifest_digest.as_str() != hex(&identity)
            || capsule
                .artifact_components
                .iter()
                .find(|component| {
                    component.component_id
                        == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
                })
                .map(|component| &component.content_digest)
                != ptv_index_digest.as_ref()
        {
            return Err("data refresh observation identity rejected".into());
        }
        Ok(RetainedDataRefresh {
            effect,
            original_work_id: row.try_get("original_work_id").map_err(rejected)?,
            ptv_index_digest,
            source_proof: row.try_get("source_proof").map_err(rejected)?,
        })
    };
    let retained = read()?;
    // Bind cryptographically verified ancestry to the genuine original approved
    // work's observed capsule, rather than trusting the row's work identifier.
    let (base, _) = retained
        .effect
        .lineage()
        .verify_historical_base(fleet, retained.effect.capsule())
        .map_err(|_| "data refresh policy ancestry rejected")?;
    let exists: bool = sqlx::query_scalar(
        "select exists(select 1 from control.runtime_activation_observation
         where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3
          and configuration_work_id=$4 and capsule_digest=$5)",
    )
    .bind(participant)
    .bind(privacy)
    .bind(target)
    .bind(retained.original_work_id)
    .bind(format!(
        "sha256:{}",
        base.digest()
            .map_err(|_| "data refresh base rejected")?
            .as_str()
    ))
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| {
        crate::target_disposition::report_database_failure("original_ancestry_read", &error);
        "data refresh ancestry unavailable"
    })?;
    if !exists {
        return Err("data refresh approved ancestry missing".into());
    }
    Ok(Some(retained))
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_observation(
    tx: &mut Transaction<'_, Postgres>,
    participant: Uuid,
    privacy: Uuid,
    original_work: Uuid,
    effect: &VerifiedDataRefreshEffect,
    ptv_index_digest: Option<&Digest>,
    source_proof: &serde_json::Value,
) -> Result<(), String> {
    let capsule = effect.capsule();
    let predecessor = capsule
        .previous_capsule_digest
        .as_ref()
        .ok_or("data refresh predecessor unavailable")?;
    let target =
        Uuid::parse_str(&capsule.target_runtime_id).map_err(|_| "data refresh target rejected")?;
    let id = Uuid::parse_str(&capsule.capsule_id).map_err(|_| "data refresh identity rejected")?;
    if [participant, privacy, original_work, target, id]
        .iter()
        .any(|id| id.get_version_num() != 7)
    {
        return Err("data refresh scope rejected".into());
    }
    let lineage = pc_policy_core::pc_cbor_1(effect.lineage());
    sqlx::query(
        "insert into control.runtime_data_refresh_observation
         (participant_id,privacy_domain_id,runtime_target_id,runtime_data_refresh_id,original_work_id,
          capsule_generation,predecessor_digest,capsule_digest,xds_version_digest,
          identity_manifest_digest,ptv_index_digest,capsule_valid_until_ns,
          signed_capsule,activation_token,activation_receipt,lineage_cbor,source_proof)
         values($1,$2,$3,$4,$5,$6::text::numeric,$7,$8,$9,decode($10,'hex'),decode($11,'hex'),
          $12::text::numeric,$13,$14,$15,$16,$17)",
    )
    .bind(participant).bind(privacy).bind(target).bind(id).bind(original_work)
    .bind(capsule.generation.to_string())
    .bind(format!("sha256:{}", predecessor.as_str()))
    .bind(format!("sha256:{}", capsule.digest().map_err(|_| "data refresh capsule rejected")?.as_str()))
    .bind(format!("sha256:{}", effect.xds_version().as_str()))
    .bind(capsule.identity_snapshot_manifest_digest.as_str())
    .bind(ptv_index_digest.map(Digest::as_str)).bind(capsule.hard_expiry_ns.to_string())
    .bind(effect.signed_capsule()).bind(effect.activation_token())
    .bind(effect.activation_receipt()).bind(lineage).bind(source_proof)
    .execute(&mut **tx).await.map_err(|error| {crate::target_disposition::report_database_failure("observation_insert",&error); "data refresh observation rejected"})?;
    Ok(())
}
