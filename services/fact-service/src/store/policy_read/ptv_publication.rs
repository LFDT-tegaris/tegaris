//! Off-path original publication reads and short retained Fact fences. An
//! admitted local index alone is never a current user disclosure capability.
use super::*;
use crate::{VerifiedPtvIndex, ptv_publication::PtvIndexPublication};
use pc_facts_core::ptv_index::PtvIndexScope;
#[path = "ptv_queries.rs"]
mod queries;
const MAXIMUM_WAIT_MS: u64 = 5_000;

pub struct PtvPublicationLease {
    transaction: Transaction<'static, Postgres>,
    scope: PtvIndexScope,
    signed_digest: pc_runtime_types::Digest,
    entries: Vec<serde_json::Value>,
    deadline_ms: u64,
    installed_generation: bool,
    covered: bool,
}
impl PtvPublicationLease {
    pub fn valid_until_ms(&self) -> u64 {
        self.deadline_ms
    }
    pub async fn revalidate(&mut self) -> Result<(), FactStoreError> {
        let now = queries::now(&mut self.transaction).await?;
        if now >= self.deadline_ms {
            return Err(FactStoreError::Lifecycle);
        }
        let head = if self.installed_generation {
            queries::installed(&mut self.transaction, &self.scope, &self.signed_digest).await?
        } else {
            queries::head(&mut self.transaction, &self.scope).await?
        }
        .ok_or(FactStoreError::Lifecycle)?;
        if u64::try_from(head.try_get::<i64, _>("not_before_ms")?)
            .ok()
            .is_none_or(|start| now < start)
            || pc_runtime_types::Digest::of(&head.try_get::<Vec<u8>, _>("original_cose")?)
                != self.signed_digest
            || u64::try_from(head.try_get::<i64, _>("expires_at_ms")?)
                .ok()
                .is_none_or(|expiry| now >= expiry)
            || (!self.covered
                && head.try_get::<serde_json::Value, _>("entries")?
                    != self
                        .entries
                        .first()
                        .cloned()
                        .unwrap_or(serde_json::json!([])))
        {
            return Err(FactStoreError::Lifecycle);
        }
        for entries in &self.entries {
            let rows = queries::records(&mut self.transaction, &self.scope, entries, false).await?;
            if rows.len() != entries.as_array().ok_or(FactStoreError::Lifecycle)?.len()
                || rows.iter().any(|row| {
                    !row.try_get::<bool, _>("eligible").is_ok_and(|value| value)
                        || (!self.covered
                            && !row
                                .try_get::<i64, _>("fresh_until_ms")
                                .is_ok_and(|until| until > now as i64))
                })
            {
                return Err(FactStoreError::Lifecycle);
            }
        }
        Ok(())
    }
    pub async fn release(self) -> Result<(), FactStoreError> {
        self.transaction.rollback().await?;
        Ok(())
    }
}
impl PolicyFactReader {
    pub async fn ptv_publication(
        &self,
        scope: &PtvIndexScope,
        budget_ms: u64,
    ) -> Result<Option<PtvIndexPublication>, FactStoreError> {
        validate(scope, budget_ms)?;
        let mut tx = self.pool.begin().await?;
        queries::acquire(&mut tx, scope, budget_ms).await?;
        let Some(head) = queries::head(&mut tx, scope).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        let now = queries::now(&mut tx).await?;
        let original: Vec<u8> = head.try_get("original_cose")?;
        let claims = self.verifier.verify_index_signature(&original)?;
        if &claims.scope != scope {
            return Err(FactStoreError::Lifecycle);
        }
        let mut artifacts = super::super::ptv::load_pages(&mut tx, &claims).await?;
        let entries = claims.page_entries(|d| {
            artifacts
                .get(&pc_runtime_types::Digest::parse(d.strip_prefix("sha256:")?).ok()?)
                .cloned()
        })?;
        if claims.coverage.is_none()
            && head.try_get::<serde_json::Value, _>("entries")?
                != serde_json::to_value(&entries).map_err(|_| FactStoreError::Lifecycle)?
        {
            return Err(FactStoreError::Lifecycle);
        }
        let mut all_eligible = true;
        for group in entries.chunks(pc_facts_core::ptv_index::PAGE_SIZE) {
            let rows = queries::records(
                &mut tx,
                scope,
                &serde_json::to_value(group).map_err(|_| FactStoreError::Lifecycle)?,
                true,
            )
            .await?;
            if rows.len() != group.len() {
                return Err(FactStoreError::Lifecycle);
            }
            for row in rows {
                all_eligible &= row.try_get::<bool, _>("eligible")?;
                let record = super::super::signed_record::verify(
                    &row,
                    &self.verifier,
                    &scope.participant_id,
                    &scope.privacy_domain_id,
                )?
                .ok_or(FactStoreError::Lifecycle)?;
                if record.identity.fact_schema_id != pc_facts_core::PTV_FACT_SCHEMA_ID {
                    return Err(FactStoreError::Lifecycle);
                }
                let manifest: Vec<u8> = row.try_get("shard_cose_sign1")?;
                let content = crate::signing::shard::content_bytes(&[row.try_get("cose_sign1")?])?;
                artifacts.insert(pc_runtime_types::Digest::of(&manifest), manifest);
                artifacts.insert(pc_runtime_types::Digest::of(&content), content);
            }
        }
        // Classify expiry only after verifying the signed historical closure.
        // This grants no current eligibility or authority to serve old bytes.
        let historical = self
            .verifier
            .verify_ptv_publication_history(&original, scope, &artifacts)?;
        if now >= historical.index().expires_at_ms() {
            return Err(FactStoreError::PtvPublicationExpired);
        }
        if !all_eligible {
            return Err(FactStoreError::Lifecycle);
        }
        // History verification already authenticated the exact closure. Check
        // both temporal bounds against the live database clock after verification.
        if !historical.index().is_current(now) {
            return Err(FactStoreError::Lifecycle);
        }
        if !historical.index().is_current(queries::now(&mut tx).await?) {
            return Err(FactStoreError::PtvPublicationExpired);
        }
        tx.rollback().await?;
        Ok(Some(historical))
    }
    pub async fn retain_ptv_publication(
        &self,
        installed: &VerifiedPtvIndex,
        budget_ms: u64,
    ) -> Result<PtvPublicationLease, FactStoreError> {
        self.retain_publication(installed, budget_ms, false).await
    }
    /// Only the installed-capsule owner uses this path. Current Fact eligibility
    /// and expiry remain fenced; a later publication is not itself revocation.
    pub async fn retain_installed_ptv_publication(
        &self,
        installed: &VerifiedPtvIndex,
        budget_ms: u64,
    ) -> Result<PtvPublicationLease, FactStoreError> {
        self.retain_publication(installed, budget_ms, true).await
    }
    async fn retain_publication(
        &self,
        installed: &VerifiedPtvIndex,
        budget_ms: u64,
        installed_generation: bool,
    ) -> Result<PtvPublicationLease, FactStoreError> {
        validate(installed.scope(), budget_ms)?;
        let mut transaction = self.pool.begin().await?;
        queries::acquire(&mut transaction, installed.scope(), budget_ms).await?;
        let now = queries::now(&mut transaction).await?;
        if !installed.is_current(now) {
            return Err(FactStoreError::Lifecycle);
        }
        let deadline = now
            .checked_add(budget_ms)
            .ok_or(FactStoreError::Lifecycle)?
            .min(installed.expires_at_ms());
        let size = if installed.covered() {
            pc_facts_core::ptv_index::PAGE_SIZE
        } else {
            4096
        };
        let entries = installed
            .references()
            .chunks(size)
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| FactStoreError::Lifecycle)?;
        let mut lease = PtvPublicationLease {
            transaction,
            scope: installed.scope().clone(),
            signed_digest: installed.digest().clone(),
            entries,
            deadline_ms: deadline,
            installed_generation,
            covered: installed.covered(),
        };
        lease.revalidate().await?;
        Ok(lease)
    }
}
fn validate(scope: &PtvIndexScope, budget: u64) -> Result<(), FactStoreError> {
    scope.validate()?;
    if budget == 0 || budget > MAXIMUM_WAIT_MS {
        return Err(FactStoreError::Lifecycle);
    }
    Ok(())
}
