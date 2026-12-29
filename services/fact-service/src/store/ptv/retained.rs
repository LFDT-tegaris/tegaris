//! Only immutable original Fact/source custody permits historical source
//! signature verification. A public request never supplies a past clock.
use super::*;
use openpc_multi_rpc::journal::{PtvCandidatePin, VerifiedPtvJournalCandidate};
use pc_facts_core::{FactObject, FactSubject};
pub(crate) struct RetainedPtvSource {
    candidate: VerifiedPtvJournalCandidate,
    predecessor_digest: String,
    fact_candidate_id: String,
}
impl RetainedPtvSource {
    pub(crate) fn into_parts(self) -> (VerifiedPtvJournalCandidate, String, String) {
        (
            self.candidate,
            self.predecessor_digest,
            self.fact_candidate_id,
        )
    }
}
impl FactStore {
    pub(crate) async fn retained_ptv_sources(
        &self,
        source: &mut AuthorizedPtvPublication,
        pin: &PtvCandidatePin,
        verifier: &FactSignatureVerifier,
    ) -> Result<Vec<RetainedPtvSource>, FactStoreError> {
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        if source.scope.participant_id != pin.participant_id
            || source.scope.privacy_domain_id != pin.privacy_domain_id
            || source.scope.runtime_target_id != pin.runtime_target_id
        {
            return Err(FactStoreError::Lifecycle);
        }
        let mut tx = self.pool.begin().await?;
        set_context(
            &mut tx,
            &source.scope.participant_id,
            &source.scope.privacy_domain_id,
        )
        .await?;
        let now =
            i64::try_from(reads::now_ms(&mut tx).await?).map_err(|_| FactStoreError::Lifecycle)?;
        let mut batch = Vec::new();
        for row in reads::due_sources(&mut tx, &source.scope, now).await? {
            if !row.try_get::<bool, _>("ready")? || row.try_get::<bool, _>("conflicting")? {
                return Err(FactStoreError::Lifecycle);
            }
            let stored = super::super::signed_record::load(
                &mut tx,
                &source.scope.participant_id,
                &source.scope.privacy_domain_id,
                &row.try_get::<String, _>("candidate_id")?,
            )
            .await?;
            let record = super::super::signed_record::verify(
                &stored,
                verifier,
                &source.scope.participant_id,
                &source.scope.privacy_domain_id,
            )?
            .ok_or(FactStoreError::Lifecycle)?;
            if stored.try_get::<String, _>("lifecycle_state")? != "FINALIZED" {
                return Err(FactStoreError::Lifecycle);
            }
            let original: Vec<u8> = row.try_get("source_cose")?;
            let original_time = u64::try_from(row.try_get::<i64, _>("source_verified_at_ms")?)
                .map_err(|_| FactStoreError::Lifecycle)?;
            let candidate = VerifiedPtvJournalCandidate::verify(&original, pin, original_time)
                .map_err(|_| FactStoreError::Lifecycle)?;
            // Reuse execution and selector evidence only for the exact original
            // signed journal bytes independently verified at admission.
            let provenance: Vec<u8> = stored.try_get("canonical_provenance")?;
            let claims: serde_json::Value = ciborium::from_reader(provenance.as_slice())
                .map_err(|_| FactStoreError::Lifecycle)?;
            let digest = pc_runtime_types::Digest::of(&original);
            let projection = candidate.projection();
            let mined = projection
                .mined_anchor
                .as_ref()
                .ok_or(FactStoreError::Lifecycle)?;
            let anchor = &record.identity.chain_anchor;
            if claims["originalCandidateCoseDigest"].as_str() != Some(digest.as_str())
                || anchor.block_height != mined.block_number
                || anchor.block_hash != format!("0x{}", mined.block_hash.as_str())
                || anchor.transaction_index != Some(mined.transaction_index)
                || anchor.chain_id != projection.transaction.chain_id.to_string()
                || anchor.genesis_hash != source.scope.genesis_hash
            {
                return Err(FactStoreError::Lifecycle);
            }
            let ptv = projection
                .admission
                .ptv
                .as_ref()
                .ok_or(FactStoreError::Lifecycle)?;
            let expected_object = FactObject::TransactionViewers {
                sender: ptv.sender.clone(),
                viewers: ptv.normalized_viewers.clone(),
                normalized_viewer_digest: format!(
                    "sha256:{}",
                    ptv.normalized_viewer_digest.as_str()
                ),
                admission_digest: format!("sha256:{}", projection.intent.admission_digest.as_str()),
            };
            if record.value != expected_object
                || !matches!(&record.identity.typed_subject,FactSubject::TransactionVisibility {
                runtime_binding_id,contract_method_policy_id,contract_method_policy_revision,runtime_binding_revision,transaction_hash
            } if *runtime_binding_id==projection.admission.runtime_binding_id && *contract_method_policy_id==ptv.contract_method_policy_id
                && *contract_method_policy_revision==ptv.contract_method_policy_revision && *runtime_binding_revision==ptv.runtime_binding_revision
                && *transaction_hash==row.try_get::<String,_>("transaction_hash")?)
            {
                return Err(FactStoreError::Lifecycle);
            }
            batch.push(RetainedPtvSource {
                candidate,
                predecessor_digest: record.identity.local_fact_digest,
                fact_candidate_id: uuid::Uuid::now_v7().to_string(),
            });
        }
        tx.rollback().await?;
        Ok(batch)
    }
}
