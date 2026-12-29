//! Reuse the current source owners for a data-only installation. Preparation
//! contains no invented effect receipt; only a verified native effect is recorded.
use super::*;
use super::{current_data::HeldCurrentData, fact_custody::PreparedDispositionSource};
use crate::runtime_data_refresh::{VerifiedDataRefreshEffect, queries::insert_observation};
use crate::runtime_target::disposition::TargetDispositionBootstrap;
use openpc_fact_service::ptv_publication::PtvIndexPublication;
use openpc_runtime_agent::{RuntimeCapsule, data_refresh::DataRefreshLineage};
use std::collections::BTreeMap;
use uuid::Uuid;

pub struct PreparedRefreshSources<'a> {
    store: &'a TargetDispositionStore,
    installed: &'a crate::runtime_data_refresh::PreparedDataSources,
    peer: crate::TargetIdentity,
    capsule: RuntimeCapsule,
    publication: Option<&'a PtvIndexPublication>,
    bootstrap: TargetDispositionBootstrap,
    prepared: PreparedDispositionSource<'a>,
    refresh_head: serde_json::Value,
    provider_evidence: Option<&'a serde_json::Value>,
}
pub struct RetainedRefreshSources {
    proof: serde_json::Value,
    held: HeldCurrentData,
    expected_capsule: Digest,
    ptv_index_digest: Option<Digest>,
    participant: Uuid,
    privacy: Uuid,
    original_work: Uuid,
}
impl TargetDispositionStore {
    pub fn data_refresh_installation(
        &self,
    ) -> Result<&crate::runtime_data_refresh::DataRefreshInstallation> {
        self.data_refresh_installation
            .as_ref()
            .ok_or_else(unavailable)
    }

    /// A metadata preflight avoids requiring a future serving target at first
    /// start. Native custody and current sources remain independently verified.
    pub async fn prepare_data_installation(
        &self,
        peer: &crate::TargetIdentity,
    ) -> Result<Option<crate::runtime_data_refresh::PreparedDataSources>> {
        let Some(native) = self.prepare_native_data_installation(peer).await? else {
            return Ok(None);
        };
        self.finish_native_data_installation(native).await.map(Some)
    }

    pub async fn prepare_native_data_installation(
        &self,
        peer: &crate::TargetIdentity,
    ) -> Result<Option<crate::runtime_data_refresh::NativeDataSources>> {
        let mut tx = self.pool.begin().await.map_err(|_| unavailable())?;
        self.context(&mut tx).await?;
        let head = current_data_queries::serving_data_head(&mut tx, &peer.target_id).await?;
        let Some(head) = head else {
            tx.rollback().await.map_err(database_error)?;
            return Ok(None);
        };
        if !head_requires_serving_validation(
            head.get("action").and_then(|v| v.as_str()),
            head.get("source"),
            None,
        ) {
            // Fresh data is needed to leave a renewal withdrawal. This does
            // not establish serving or allow another owner's suspension.
            if head["action"] != "Withdraw" || head["cause"]["owner"] != "Workload" {
                tx.rollback().await.map_err(database_error)?;
                return Ok(None);
            }
            self.lock_renewal_refresh_head(&mut tx, peer, &head).await?;
        }
        tx.rollback().await.map_err(database_error)?;
        let key = self
            .runtime_target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let agent = openpc_runtime_agent::RuntimeWireVerifier::from_public_key_bytes(&key)
            .map_err(|_| unavailable())?;
        let id = |value: &str| Uuid::parse_str(value).map_err(|_| unavailable());
        let Some(data) = self.data_refresh_installation()?.read_native(
            id(&self.participant)?,
            id(&self.privacy)?,
            id(&peer.target_id)?,
            &self.runtime_control,
            &agent,
        )?
        else {
            return Ok(None);
        };
        let token = self
            .runtime_control
            .verify_activation_token(data.native.activation_token())
            .map_err(|_| unavailable())?;
        let mut tx = self.pool.begin().await.map_err(|_| unavailable())?;
        self.context(&mut tx).await?;
        current_data_queries::require_installed_head(
            &mut tx,
            data.native.capsule(),
            &token.xds_version_digest,
        )
        .await?;
        self.require_recorded_native_data(&mut tx, &data.native, &data.manifest)
            .await?;
        tx.rollback().await.map_err(|_| unavailable())?;
        Ok(Some(data))
    }

    pub async fn finish_native_data_installation(
        &self,
        native: crate::runtime_data_refresh::NativeDataSources,
    ) -> Result<crate::runtime_data_refresh::PreparedDataSources> {
        let data = self
            .data_refresh_installation()?
            .prepare_from_native(native, &self.runtime_control, false)
            .await
            .map_err(|_| unavailable())?;
        let token = self
            .runtime_control
            .verify_activation_token(data.native.activation_token())
            .map_err(|_| unavailable())?;
        let mut tx = self.pool.begin().await.map_err(|_| unavailable())?;
        self.context(&mut tx).await?;
        current_data_queries::require_installed_head(
            &mut tx,
            data.native.capsule(),
            &token.xds_version_digest,
        )
        .await?;
        self.require_recorded_data(&mut tx, &data).await?;
        tx.rollback().await.map_err(database_error)?;
        Ok(data)
    }

    pub(super) async fn lock_renewal_refresh_head(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        peer: &crate::TargetIdentity,
        head: &serde_json::Value,
    ) -> Result<()> {
        if head["action"] != "Withdraw"
            || head["cause"]["kind"] != "Dependency"
            || head["cause"]["owner"] != "Workload"
            || head["target"]
                != serde_json::to_value(self.bootstrap_identity(tx, peer).await?)
                    .map_err(|_| unavailable())?
        {
            return Err(rejected());
        }
        let revision = head["revision"].as_i64().ok_or_else(rejected)?;
        let digest: String = sqlx::query_scalar("select admission_digest from control.runtime_target_disposition_admission where participant_id=openpc.current_participant_id() and privacy_domain_id=openpc.current_privacy_domain_id() and runtime_target_id=$1::text::uuid and revision=$2")
            .bind(&peer.target_id).bind(revision).fetch_one(&mut **tx).await.map_err(database_error)?;
        let checked: serde_json::Value = sqlx::query_scalar(
            "select openpc.lock_runtime_target_credential_head($1::text::uuid,$2,$3)",
        )
        .bind(&peer.target_id)
        .bind(revision)
        .bind(&digest)
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
        if &checked != head {
            return Err(rejected());
        }
        Ok(())
    }

    pub(super) async fn require_recorded_data(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        data: &crate::runtime_data_refresh::PreparedDataSources,
    ) -> Result<()> {
        self.require_recorded_native_data(tx, &data.native, &data.manifest)
            .await
    }

    async fn require_recorded_native_data(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        native: &crate::runtime_data_refresh::VerifiedDataSnapshot,
        manifest: &crate::runtime_target::TargetBootstrapManifest,
    ) -> Result<()> {
        if native.lineage().is_none() {
            return Ok(());
        }
        let target = &manifest.target_runtime_id;
        let key = self
            .runtime_target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(target)
            .cloned()
            .ok_or_else(unavailable)?;
        let agent = openpc_runtime_agent::RuntimeWireVerifier::from_public_key_bytes(&key)
            .map_err(|_| unavailable())?;
        let id = |value: &str| Uuid::parse_str(value).map_err(|_| unavailable());
        let recorded = crate::runtime_data_refresh::queries::load_current_observation(
            tx,
            id(&self.participant)?,
            id(&self.privacy)?,
            id(target)?,
            &self.runtime_control,
            &agent,
            &manifest.agent_signer_id,
        )
        .await?
        .ok_or_else(|| {
            eprintln!("{}",serde_json::json!({"event":"runtime_data_custody_rejected",
                "phase":"recorded_effect_missing","targetId":target,"refreshId":native.capsule().capsule_id,
                "generation":native.capsule().generation}));
            unavailable()
        })?;
        if recorded.effect.signed_capsule() != native.signed_capsule()
            || recorded.effect.activation_token() != native.activation_token()
            || recorded.effect.activation_receipt() != native.activation_receipt()
            || manifest
                .target_disposition
                .as_ref()
                .map(|d| d.source.original_work_id.as_str())
                != Some(recorded.original_work_id.to_string().as_str())
        {
            eprintln!(
                "{}",
                serde_json::json!({"event":"runtime_data_custody_rejected",
                "phase":"recorded_effect_mismatch","targetId":target,"refreshId":native.capsule().capsule_id,
                "generation":native.capsule().generation})
            );
            return Err(unavailable());
        }
        Ok(())
    }

    pub async fn prepare_refresh_sources<'a>(
        &'a self,
        peer: &crate::TargetIdentity,
        signed_capsule: &[u8],
        artifacts: &BTreeMap<Digest, Vec<u8>>,
        lineage: &DataRefreshLineage,
        provider_evidence: Option<&'a serde_json::Value>,
        publication: Option<&'a PtvIndexPublication>,
        bootstrap: &TargetDispositionBootstrap,
        installed: &'a crate::runtime_data_refresh::PreparedDataSources,
    ) -> Result<PreparedRefreshSources<'a>> {
        let capsule = self
            .runtime_control
            .verify_capsule(signed_capsule)
            .map_err(|_| unavailable())?;
        let (base, _) = lineage
            .verify_historical_base(&self.runtime_control, &capsule)
            .map_err(|_| unavailable())?;
        if capsule.target_runtime_id != peer.target_id
            || bootstrap.source.capsule_digest != base.digest().map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
        let installed_ptv = capsule.artifact_components.iter().find(|component| {
            component.component_id == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
        });
        if installed_ptv.map(|component| &component.content_digest)
            != publication.map(|publication| publication.index().digest())
        {
            return Err(unavailable());
        }
        if let Some(publication) = publication {
            let scope = publication.index().scope();
            if scope.runtime_target_id != peer.target_id
                || scope.participant_id != self.participant
                || scope.privacy_domain_id != self.privacy
            {
                return Err(unavailable());
            }
        }
        let prepared = self
            .prepare_policy_data_sources(&capsule, artifacts, Some(lineage))
            .await?;
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        let head = current_data_queries::serving_data_head(&mut tx, &peer.target_id)
            .await?
            .ok_or_else(unavailable)?;
        if head["action"] == "Withdraw" {
            self.lock_renewal_refresh_head(&mut tx, peer, &head).await?;
        } else {
            if !head_requires_serving_validation(
                head.get("action").and_then(|v| v.as_str()),
                head.get("source"),
                None,
            ) {
                return Err(rejected());
            }
        }
        tx.rollback().await.map_err(database_error)?;
        Ok(PreparedRefreshSources {
            store: self,
            installed,
            refresh_head: head,
            provider_evidence,
            peer: peer.clone(),
            capsule,
            publication,
            bootstrap: bootstrap.clone(),
            prepared,
        })
    }
}
impl PreparedRefreshSources<'_> {
    pub async fn retain(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<RetainedRefreshSources> {
        self.store
            .lock_fact_disposition_roots(tx, &self.peer.target_id)
            .await?;
        let head = current_data_queries::serving_data_head(tx, &self.peer.target_id).await?;
        if head.as_ref() != Some(&self.refresh_head) {
            return Err(rejected());
        }
        if self.refresh_head["action"] == "Withdraw" {
            self.store
                .lock_renewal_refresh_head(tx, &self.peer, &self.refresh_head)
                .await?;
        }
        if let Some(publication) = self.publication {
            crate::fact_admission::require_ptv_admitted_in(tx, publication).await?;
        }
        let mut sources = self
            .prepared
            .lock(self.store, tx, &self.peer.target_id)
            .await?;
        let identity = self
            .store
            .bootstrap_identity(sources.transaction(), &self.peer)
            .await?;
        if identity != self.bootstrap.target {
            return Err(unavailable());
        }
        let transaction = current_data_queries::transaction_id(sources.transaction()).await?;
        let mut proof = serde_json::json!({"version":1,"transactionId":transaction,"targetId":self.peer.target_id,
            "target":identity,"source":self.bootstrap.source,"capsuleDigest":self.capsule.digest().map_err(|_| unavailable())?,
            "capsuleValidUntilNs":self.capsule.hard_expiry_ns.to_string(),"policyGenerationDigest":self.capsule.policy_bundle_digest,
            "identityManifestDigest":self.capsule.identity_snapshot_manifest_digest,"sourceMode":"FACT_FREE",
            "ptvIndexDigest":self.publication.map(|publication| publication.index().digest())});
        if let Some(evidence) = self.provider_evidence {
            proof["providerEvidence"] = evidence.clone();
        }
        self.prepared.actor_scope().bind_proof(&mut proof)?;
        sources.bind_proof(&mut proof)?;
        let source = serde_json::to_value(&self.bootstrap.source).map_err(|_| unavailable())?;
        self.store
            .lock_current_sources_with_data(
                sources.transaction(),
                &self.peer.target_id,
                &source,
                &proof,
                "REFRESH",
                Some(self.installed),
            )
            .await?;
        let live = sources.acquire().await?;
        let facts = live.into_commit_fence().await?;
        let installation = self
            .store
            .data_refresh_installation
            .as_ref()
            .ok_or_else(unavailable)?;
        let ptv = match self.publication {
            Some(publication) if crate::runtime_data_refresh::expired_index(publication)? => {
                let previous = self
                    .installed
                    .native
                    .capsule()
                    .artifact_components
                    .iter()
                    .find(|c| {
                        c.component_id
                            == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
                    })
                    .ok_or_else(unavailable)?;
                if previous.content_digest != *publication.index().digest() {
                    return Err(unavailable());
                }
                proof["ptvExpiredAtMs"] = publication.index().expires_at_ms().to_string().into();
                None
            }
            Some(publication) => {
                let lease = installation
                    .facts()
                    .retain_ptv_publication(publication.index(), 5000)
                    .await
                    .map_err(|error| match error {
                        openpc_fact_service::FactStoreError::Database(error) => {
                            if error.as_database_error().is_some_and(|db| {
                                matches!(db.code().as_deref(), Some("55P03" | "57014"))
                            }) {
                                TARGET_DISPOSITION_BUSY.into()
                            } else {
                                database_error(error)
                            }
                        }
                        _ => unavailable(),
                    })?;
                proof["ptvValidUntilNs"] = lease
                    .valid_until_ms()
                    .saturating_mul(1_000_000)
                    .min(self.capsule.hard_expiry_ns)
                    .to_string()
                    .into();
                Some(lease)
            }
            None => None,
        };
        let id = |value: &str| Uuid::parse_str(value).map_err(|_| unavailable());
        Ok(RetainedRefreshSources {
            proof,
            held: HeldCurrentData { ptv, facts },
            expected_capsule: self.capsule.digest().map_err(|_| unavailable())?,
            ptv_index_digest: self
                .publication
                .map(|publication| publication.index().digest().clone()),
            participant: id(&self.store.participant)?,
            privacy: id(&self.store.privacy)?,
            original_work: id(&self.bootstrap.source.original_work_id)?,
        })
    }
}
impl RetainedRefreshSources {
    pub async fn revalidate(&mut self) -> Result<()> {
        self.held.revalidate().await
    }
    pub async fn record_effect(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        effect: &VerifiedDataRefreshEffect,
    ) -> Result<()> {
        self.revalidate().await?;
        if effect.capsule().digest().map_err(|_| unavailable())? != self.expected_capsule {
            return Err(unavailable());
        }
        let mut proof = self.proof.clone();
        proof["originalReceiptDigest"] = serde_json::json!(Digest::of(effect.activation_receipt()));
        proof["originalTokenDigest"] = serde_json::json!(Digest::of(effect.activation_token()));
        insert_observation(
            tx,
            self.participant,
            self.privacy,
            self.original_work,
            effect,
            self.ptv_index_digest.as_ref(),
            &proof,
        )
        .await?;
        self.revalidate().await
    }
    pub async fn release(self) -> Result<()> {
        self.held.release().await
    }
}
