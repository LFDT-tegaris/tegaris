use super::*;
use pc_facts_core::ptv_index::PtvIndexScope;

/// Snapshot material for detached observation. A concurrent admission or
/// replacement invalidates this plan before anything can be published.
pub(crate) struct CoveragePlan {
    pub(crate) anchors: BTreeMap<u64, String>,
    pub(super) entries: BTreeMap<String, String>,
    pub(super) previous: Option<pc_facts_core::ptv_index::PtvCoverage>,
    pub(crate) clean: Option<PtvTransactionIndex>,
    pub(super) predecessor: Option<String>,
}

impl FactStore {
    pub(crate) async fn coverage_plan(
        &self,
        scope: &PtvIndexScope,
        verifier: &FactSignatureVerifier,
    ) -> Result<CoveragePlan, FactStoreError> {
        let mut tx = self.pool.begin().await?;
        set_context(&mut tx, &scope.participant_id, &scope.privacy_domain_id).await?;
        let mut anchors = BTreeMap::new();
        let mut entries = BTreeMap::new();
        let mut previous = None;
        let prior:Option<Vec<u8>>=sqlx::query_scalar("select original_cose from facts.ptv_index_publication
            where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and chain_id=$4::text::numeric
            order by sequence desc limit 1")
            .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
            .bind(scope.chain_id.to_string()).fetch_optional(&mut *tx).await?;
        let predecessor = prior
            .as_ref()
            .map(|bytes| crate::signing::shard::digest_text(&pc_facts_core::sha256(bytes)));
        if let Some(bytes) = prior {
            let index = verifier.verify_index_signature(&bytes)?;
            if &index.scope != scope {
                return Err(FactStoreError::Lifecycle);
            }
            if let Some(proof) = &index.coverage {
                if proof.anchor_height > 0 {
                    anchors.insert(proof.anchor_height, proof.anchor_hash.clone());
                }
                if !pending(&mut tx, scope).await? {
                    tx.rollback().await?;
                    return Ok(CoveragePlan {
                        anchors,
                        entries,
                        predecessor,
                        previous: None,
                        clean: Some(index),
                    });
                }
                previous = index.coverage;
            }
        }
        let rows=sqlx::query("select h.transaction_hash,h.candidate_id,l.fact_digest
            from facts.ptv_current_occurrence h join facts.ptv_transaction_lookup l using(candidate_id,participant_id,privacy_domain_id)
            where h.participant_id=$1 and h.privacy_domain_id=$2 and h.runtime_target_id=$3 and h.chain_id=$4::text::numeric and (not $5::boolean or not h.published)")
            .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
            .bind(scope.chain_id.to_string()).bind(previous.is_some()).fetch_all(&mut *tx).await?;
        for row in rows {
            let hash: String = row.try_get("transaction_hash")?;
            let digest =
                crate::signing::shard::digest_text(&row.try_get::<Vec<u8>, _>("fact_digest")?);
            entries.insert(hash, digest.clone());
            let original = super::super::signed_record::load(
                &mut tx,
                &scope.participant_id,
                &scope.privacy_domain_id,
                &row.try_get::<String, _>("candidate_id")?,
            )
            .await?;
            let record = super::super::signed_record::verify(
                &original,
                verifier,
                &scope.participant_id,
                &scope.privacy_domain_id,
            )?
            .ok_or(FactStoreError::Lifecycle)?;
            let block = record.identity.chain_anchor;
            if record.identity.local_fact_digest != digest
                || block.block_height == 0
                || anchors
                    .insert(block.block_height, block.block_hash.clone())
                    .is_some_and(|h| h != block.block_hash)
            {
                return Err(FactStoreError::Lifecycle);
            }
        }
        tx.rollback().await?;
        Ok(CoveragePlan {
            anchors,
            entries,
            predecessor,
            previous,
            clean: None,
        })
    }
}

async fn pending(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
) -> Result<bool, FactStoreError> {
    Ok(sqlx::query_scalar("select exists(select 1 from facts.ptv_current_occurrence
       where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and chain_id=$4::text::numeric and not published)")
       .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
       .bind(scope.chain_id.to_string()).fetch_one(&mut **tx).await?)
}

impl FactStore {
    /// Renew just the signed checkpoint. No audience fetch, rewrite or
    /// re-signing. Dirty pages must return through full publication.
    pub(crate) async fn renew_coverage(
        &self,
        source: &mut AuthorizedPtvPublication,
        signer: &PurposeBoundFactSigner,
        plan: CoveragePlan,
        observed: crate::source_authority::CoverageObservation,
    ) -> Result<(), FactStoreError> {
        observed.require_same_source(source)?;
        let mut index = plan.clean.ok_or(FactStoreError::Lifecycle)?;
        let mut tx = self.pool.begin().await?;
        let scope = &source.scope;
        set_context(&mut tx, &scope.participant_id, &scope.privacy_domain_id).await?;
        writes::lock_scope(&mut tx, scope).await?;
        let (sequence, prior) = reads::head(&mut tx, scope).await?;
        if &index.scope != scope || prior != plan.predecessor || pending(&mut tx, scope).await? {
            return Err(FactStoreError::PtvPredecessorChanged);
        }
        let old = index.coverage.take().ok_or(FactStoreError::Lifecycle)?;
        let mut claims = observed.claims;
        if old.anchor_hash != claims.anchor_hash || old.anchor_height != claims.anchor_height {
            return Err(FactStoreError::Lifecycle);
        }
        claims.pages = old.pages;
        claims.entry_count = old.entry_count;
        index.coverage = Some(claims);
        index.publication_id = uuid::Uuid::now_v7().to_string();
        index.sequence = sequence;
        index.predecessor_digest = prior;
        index.not_before_ms = reads::now_ms(&mut tx).await?;
        index.expires_at_ms = observed.expires.min(source.expires_at_ms);
        index.max_age_ms = source.profile.maximum_staleness_ms;
        index.source_digest = source.source_digest.clone();
        let cose = signer.sign_ptv_index(&index.to_cbor()?)?;
        if signer.verifier().verify_index_signature(&cose)? != index {
            return Err(FactStoreError::Lifecycle);
        }
        let material = serde_json::to_vec(&index).map_err(|_| FactStoreError::Lifecycle)?;
        let capability = self.capabilities.ptv_index(&material, &cose);
        source.confirm_live().await?;
        writes::commit(&mut tx, &material, &cose, &capability).await?;
        source.confirm_live().await?;
        tx.commit().await?;
        Ok(())
    }
}
