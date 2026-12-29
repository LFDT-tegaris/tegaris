//! Historical proof ingestion. No submit authority, provider call or synthetic
//! outcome is created here. Native fsynced closure and Control release are two
//! independent durable boundaries, joined by the exact original handoff.
use super::{Result, failure};
use openpc_multi_rpc::{
    deployment::{
        intent::PreparedDeploymentIntent,
        no_start::{HistoricalHandoff, NoStartClosure},
    },
    signed_transaction::SignedTransaction,
};
use pc_policy_core::deployment_policy::AdmittedDeploymentPolicy;
use pc_runtime_types::{Digest, SignedEnvelope};
use sqlx::{PgPool, Row};

fn database_failure(error: sqlx::Error, stage: &'static str) -> String {
    eprintln!(
        "{}",
        serde_json::json!({
            "event":"deployment_no_start_ingestion_database_rejected", "stage":stage,
            "sqlstate":error.as_database_error().and_then(|e|e.code()).map(|v|v.into_owned()),
            "broadcasts":0
        })
    );
    failure()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn consume(
    pool: &PgPool,
    bytes: &[u8],
    agent_key: &[u8],
    worker_key: &[u8],
    target: &str,
    command: &str,
    participant: &str,
    privacy: &str,
) -> Result<bool> {
    let signed = NoStartClosure::read_signed(bytes, agent_key)
        .map_err(|_| "deployment close signature rejected".to_owned())?;
    if signed.binding().command_id != command
        || signed.binding().target_runtime_id != target
        || signed.binding().owner.participant_id != participant
        || signed.binding().owner.privacy_domain_id != privacy
    {
        return Err("deployment close scope rejected".into());
    }
    let mut tx = super::store::scoped(pool, participant, privacy).await?;
    sqlx::query("select openpc.lock_deployment_command($1::text::uuid)")
        .bind(command)
        .execute(&mut *tx)
        .await
        .map_err(|error| database_failure(error, "command_lock"))?;
    let row = sqlx::query(include_str!(
        "../../../control-api/src/configuration/deployment/result-source.sql"
    ))
    .bind(command)
    .bind(participant)
    .bind(privacy)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| database_failure(error, "original_source"))?;
    let publication: AdmittedDeploymentPolicy = serde_json::from_slice(
        &row.try_get::<Vec<u8>, _>("publication_bytes")
            .map_err(|_| failure())?,
    )
    .map_err(|_| failure())?;
    let prepared = PreparedDeploymentIntent::restore(
        &row.try_get::<Vec<u8>, _>("preparation_bytes")
            .map_err(|_| failure())?,
        &publication,
    )
    .map_err(|_| failure())?;
    let transaction = SignedTransaction::decode(&decode(
        &row.try_get::<String, _>("signed_transaction")
            .map_err(|_| failure())?,
    )?)
    .map_err(|_| failure())?;
    let handoff = row
        .try_get::<Vec<u8>, _>("handoff_bytes")
        .map_err(|_| failure())?;
    let original = HistoricalHandoff::verify_expired(
        worker_key,
        &handoff,
        &prepared,
        &publication,
        &transaction,
        signed.observed_at_ms(),
    )
    .map_err(|_| "deployment close handoff rejected".to_owned())?;
    let envelope: SignedEnvelope<openpc_multi_rpc::deployment::custody::DeploymentHandoff> =
        serde_json::from_slice(&handoff).map_err(|_| failure())?;
    if envelope.claims.candidate_digest.as_str()
        != row
            .try_get::<String, _>("candidate_digest")
            .map_err(|_| failure())?
    {
        return Err("deployment close candidate rejected".into());
    }
    let proof = original
        .verify_closure(bytes, agent_key)
        .map_err(|_| "deployment close original binding rejected".to_owned())?;
    if let Some(prior) = row
        .try_get::<Option<Vec<u8>>, _>("signed_bytes")
        .map_err(|_| failure())?
    {
        if prior != bytes {
            return Err("deployment close conflicting result".into());
        }
        tx.commit().await.map_err(|_| failure())?;
        return Ok(false);
    }
    let digest = Digest::of(bytes);
    sqlx::query("insert into control.deployment_result(participant_id,privacy_domain_id,command_id,sequence,signed_bytes,result_digest) values($1::text::uuid,$2::text::uuid,$3::text::uuid,$4::text::numeric,$5,$6)")
        .bind(participant).bind(privacy).bind(command).bind(proof.journal_sequence().to_string()).bind(bytes).bind(format!("sha256:{}",digest.as_str()))
        .execute(&mut *tx).await.map_err(|error| database_failure(error, "proof_persistence"))?;
    let changed=sqlx::query("update control.deployment_address_reservation set state='CLOSED_NO_START' where command_id=$1::text::uuid and participant_id=$2::text::uuid and privacy_domain_id=$3::text::uuid and state='HANDOFF'")
        .bind(command).bind(participant).bind(privacy).execute(&mut *tx).await.map_err(|error| database_failure(error, "reservation_release"))?;
    if changed.rows_affected() != 1 {
        return Err(failure());
    }
    super::result_event::emit(
        &mut tx,
        proof.binding(),
        &digest,
        super::result_event::ResultKind::NoStartClosure(proof.journal_sequence()),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| database_failure(error, "commit_outcome_unknown"))?;
    eprintln!(
        "{}",
        serde_json::json!({"event":"deployment_no_start_closure_committed","commandId":command,"targetRuntimeId":target,"journalSequence":proof.journal_sequence(),"resultDigest":digest,"broadcasts":0})
    );
    Ok(true)
}

fn decode(value: &str) -> Result<Vec<u8>> {
    let text = value.strip_prefix("0x").ok_or_else(failure)?;
    if text.is_empty()
        || text.len() > 262_144
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(failure());
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| failure())?, 16)
                .map_err(|_| failure())
        })
        .collect()
}
