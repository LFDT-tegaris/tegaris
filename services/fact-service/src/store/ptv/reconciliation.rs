//! Exact committed admission recovery. Historical receipts establish custody,
//! never current Fact readiness or permission to disclose a transaction.
use super::*;
use crate::ptv::{PtvAdmissionResult, PtvStoredSource};
use base64ct::{Base64, Encoding};
use openpc_multi_rpc::journal::{PtvCandidatePin, VerifiedPtvJournalCandidate};

impl FactStore {
    pub(crate) async fn resolve_ptv_admission(
        &self,
        source: &mut AuthorizedPtvPublication,
        candidate: &VerifiedPtvJournalCandidate,
        pin: &PtvCandidatePin,
        verifier: &FactSignatureVerifier,
    ) -> Result<Option<PtvAdmissionResult>, FactStoreError> {
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        let mut tx = self.pool.begin().await?;
        set_context(
            &mut tx,
            &source.scope.participant_id,
            &source.scope.privacy_domain_id,
        )
        .await?;
        writes::lock_scope(&mut tx, &source.scope).await?;
        let result = resolve(&mut tx, source, candidate, pin, verifier).await?;
        tx.rollback().await?;
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        Ok(result)
    }
}

pub(super) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    source: &AuthorizedPtvPublication,
    incoming: &VerifiedPtvJournalCandidate,
    pin: &PtvCandidatePin,
    verifier: &FactSignatureVerifier,
) -> Result<Option<PtvAdmissionResult>, FactStoreError> {
    let hash = format!(
        "0x{}",
        incoming
            .projection()
            .transaction
            .transaction_hash
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>()
    );
    // Refresh generations retain the original source. More than one distinct
    // original is ambiguous; never choose a winner by timestamp or success.
    let rows = sqlx::query(
        "select distinct source_cose,source_verified_at_ms from facts.ptv_transaction_lookup
        where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3
        and chain_id=$4::text::numeric and transaction_hash=$5 limit 2",
    )
    .bind(&source.scope.participant_id)
    .bind(&source.scope.privacy_domain_id)
    .bind(&source.scope.runtime_target_id)
    .bind(source.scope.chain_id.to_string())
    .bind(hash)
    .fetch_all(&mut **tx)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1 {
        return Err(FactStoreError::Lifecycle);
    }
    let bytes: Vec<u8> = rows[0].try_get("source_cose")?;
    let verified_at = u64::try_from(rows[0].try_get::<i64, _>("source_verified_at_ms")?)
        .map_err(|_| FactStoreError::Lifecycle)?;
    let original = VerifiedPtvJournalCandidate::verify(&bytes, pin, verified_at)
        .map_err(|_| FactStoreError::Lifecycle)?;
    if !original.same_submission_and_inclusion(incoming)
        || (incoming.first_use_valid_until_ms().is_some() && bytes != incoming.original_cose())
    {
        return Err(FactStoreError::Lifecycle);
    }
    let receipt = receipt::load(tx, source, original.candidate_id(), verifier).await?;
    verifier
        .verify_ptv_admission_receipt(&receipt, &original)
        .map_err(|_| FactStoreError::Lifecycle)?;
    Ok(Some(PtvAdmissionResult {
        outcome: DurableAdmissionOutcome::IdempotentReplay,
        original_source: incoming
            .first_use_valid_until_ms()
            .is_none()
            .then(|| PtvStoredSource {
                cose_base64: Base64::encode_string(&bytes),
                verified_at_ms: verified_at,
            }),
        receipt,
    }))
}
