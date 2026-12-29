//! A committed admission burns first-issue authority before signer invocation.
//! A pending row is never a source from which this capability is reconstructed.
use super::*;
use fact_custody::PreparedDispositionSource;
use openpc_fact_service::source_authority::retained::RetainedFactCommitFence;
use serde_json::Value;

// The production implementation remains the installed concrete crypto owner.
// This narrow internal boundary also lets regressions count real signer calls
// independently of database rows or deterministic signature bytes.
pub(super) trait DeliverySigner {
    fn sign_delivery(&self, claims: TargetDispositionDelivery) -> Result<Vec<u8>>;
}
impl DeliverySigner for PurposeSigner {
    fn sign_delivery(&self, claims: TargetDispositionDelivery) -> Result<Vec<u8>> {
        encode_target_disposition_delivery(&self.sign(claims).map_err(|_| unavailable())?)
            .map_err(|_| unavailable())
    }
}

pub(super) struct FirstIssuePermit {
    claims: TargetDispositionDelivery,
}
impl FirstIssuePermit {
    /// Call only for the authoritative NEW INSERT result, never for readback.
    pub(super) async fn commit_new(
        tx: Transaction<'_, Postgres>,
        fence: Option<RetainedFactCommitFence>,
        claims: TargetDispositionDelivery,
    ) -> Result<Self> {
        // Fact remains fenced through the durable Control admission. A lost
        // commit response or failed post-commit fence yields no capability.
        tx.commit().await.map_err(|_| unavailable())?;
        fact_custody::finish_fact_commit(fence).await?;
        Ok(Self { claims })
    }

    pub(super) async fn commit_current_data(
        tx: Transaction<'_, Postgres>,
        mut held: super::current_data::RetainedCurrentData,
        claims: TargetDispositionDelivery,
    ) -> Result<Self> {
        held.revalidate().await?;
        tx.commit().await.map_err(database_error)?;
        held.release().await?;
        Ok(Self { claims })
    }

    pub(super) fn claims(&self) -> &TargetDispositionDelivery {
        &self.claims
    }

    // Ownership is consumed before entering the signer, including error paths.
    // No Clone/serde/reference-taking signing API or retry closure is exposed.
    pub(super) fn sign(self, signer: &impl DeliverySigner) -> Result<Vec<u8>> {
        signer.sign_delivery(self.claims)
    }
}

#[cfg(test)]
#[path = "issuance_tests.rs"]
mod tests;

impl TargetDispositionStore {
    pub(super) async fn lock_issuance(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        claims: &TargetDispositionDelivery,
        worker: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "select openpc.lock_runtime_target_disposition_issuance($1::text::uuid,$2,$3,$4)",
        )
        .bind(&claims.target.target_id)
        .bind(i64::try_from(claims.revision).map_err(|_| unavailable())?)
        .bind(format!(
            "sha256:{}",
            claims.committed_admission_digest.as_str()
        ))
        .bind(worker)
        .execute(&mut **tx)
        .await
        .map_err(|error| withdrawal_database_error("issuance", error))?;
        self.record_issuance_source(tx, claims).await
    }

    pub(super) async fn record_issuance_source(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        claims: &TargetDispositionDelivery,
    ) -> Result<()> {
        if let Some(source) = &self.source_custody {
            let original = crate::runtime_artifact_source::SourceConsumerUse {
                configuration_digest: claims.source.configuration_digest.clone(),
                consumer_id: "target-disposition-issuance".into(),
                boundary: Some(crate::runtime_artifact_source::SourceConsumerBoundary::TargetDispositionIssuance),
                target_id: Some(claims.target.target_id.clone()),
                original_id: claims.source.original_work_id.clone(),
            };
            match claims.action {
                pc_runtime_types::target_disposition::TargetDispositionAction::Withdraw => {
                    source.record_consumer_restriction(tx, original).await
                }
                _ => source.record_consumer_use(tx, original).await,
            }
            .map_err(|error| match error {
                crate::runtime_artifact_source::SourceCustodyError::Busy => {
                    TARGET_DISPOSITION_BUSY.into()
                }
                _ => unavailable(),
            })?;
        } else {
            // Keep the actual caller's scope and fence. A second transaction
            // could race installation or contend with the caller's own locks.
            crate::runtime_artifact_source::RuntimeArtifactSourceWorker::require_uninstalled_in(
                tx,
                &self.participant,
                &self.privacy,
            )
            .await
            .map_err(|_| unavailable())?;
        }
        Ok(())
    }

    pub(super) async fn issue_prepared(
        &self,
        original: &OriginalTargetActivation<'_>,
        prepared: &PreparedDispositionSource<'_>,
        proof: &Value,
        permit: FirstIssuePermit,
    ) -> Result<bool> {
        self.verify_activation_proof_binding(original, &permit.claims.source, proof)
            .await?;
        // Contention before the signer is safe to retry only while this
        // invocation still owns the original, unconsumed first-issue permit.
        let mut slot = Some(permit);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
        loop {
            let result = self.issue_once(original, prepared, proof, &mut slot).await;
            if slot.is_none()
                || result.as_ref().err().map(String::as_str) != Some(TARGET_DISPOSITION_BUSY)
                || tokio::time::Instant::now() >= deadline
            {
                return result;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    async fn issue_once(
        &self,
        original: &OriginalTargetActivation<'_>,
        prepared: &PreparedDispositionSource<'_>,
        proof: &Value,
        slot: &mut Option<FirstIssuePermit>,
    ) -> Result<bool> {
        let permit = slot.as_ref().ok_or_else(unavailable)?;
        // commit_new has already released its Fact fence. This second phase
        // starts from Control again; it never carries Fact locks into Control.
        let mut tx = self.pool.begin().await.map_err(|_| unavailable())?;
        self.context(&mut tx).await?;
        let mut sources = prepared
            .lock(self, &mut tx, &original.peer.target_id)
            .await?;
        if self
            .bootstrap_identity(sources.transaction(), original.peer)
            .await?
            != permit.claims.target
        {
            return Err(unavailable());
        }
        let operation = match permit.claims.action {
            pc_runtime_types::target_disposition::TargetDispositionAction::ConfirmActivation => {
                "CONFIRM"
            }
            pc_runtime_types::target_disposition::TargetDispositionAction::Restore => "RESTORE",
            _ => return Err(unavailable()),
        };
        // CIGL's native invalidation oracle remains required in this new
        // transaction; the relational helper cannot replace that owner.
        self.lock_current_sources(
            sources.transaction(),
            &original.peer.target_id,
            &serde_json::to_value(&permit.claims.source).map_err(|_| unavailable())?,
            proof,
            operation,
        )
        .await?;
        self.lock_issuance(sources.transaction(), &permit.claims, None)
            .await?;
        let row = sqlx::query("select binding,activation_proof,restoration_proof from control.runtime_target_disposition_admission where participant_id=openpc.current_participant_id() and privacy_domain_id=openpc.current_privacy_domain_id() and runtime_target_id=$1::text::uuid and revision=$2 and admission_digest=$3")
            .bind(&original.peer.target_id)
            .bind(i64::try_from(permit.claims.revision).map_err(|_| unavailable())?)
            .bind(format!("sha256:{}", permit.claims.committed_admission_digest.as_str()))
            .fetch_one(&mut **sources.transaction()).await.map_err(database_error)?;
        let column = match permit.claims.action {
            pc_runtime_types::target_disposition::TargetDispositionAction::ConfirmActivation => {
                "activation_proof"
            }
            pc_runtime_types::target_disposition::TargetDispositionAction::Restore => {
                "restoration_proof"
            }
            _ => return Err(unavailable()),
        };
        let stored: Value = row.try_get(column).map_err(|_| unavailable())?;
        let mut binding: Value = row.try_get("binding").map_err(|_| unavailable())?;
        binding.as_object_mut().ok_or_else(unavailable)?.insert(
            "committed_admission_digest".into(),
            serde_json::to_value(&permit.claims.committed_admission_digest)
                .map_err(|_| unavailable())?,
        );
        if stored != *proof
            || serde_json::from_value::<TargetDispositionDelivery>(binding)
                .map_err(|_| unavailable())?
                != permit.claims
        {
            return Err(unavailable());
        }
        sources.require_issuance_proof(proof, original)?;
        let mut live = sources.acquire().await?;
        live.revalidate().await?;
        let wire = slot
            .take()
            .ok_or_else(unavailable)?
            .sign(&self.control_signer)?;
        self.commit_in_transaction(live.transaction(), "DELIVERY", &wire)
            .await?;
        let fence = live.into_commit_fence().await?;
        tx.commit().await.map_err(|_| unavailable())?;
        fact_custody::finish_fact_commit(fence).await?;
        Ok(false)
    }
}
