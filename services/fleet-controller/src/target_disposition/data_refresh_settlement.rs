//! Complete only a missing Control observation of an authenticated native effect.
//! Historical custody never renews data or changes a Control disposition.
use super::*;
use crate::runtime_data_refresh::{VerifiedDataRefreshEffect, queries::insert_observation};
use openpc_runtime_agent::RuntimeWireVerifier;
use uuid::Uuid;

impl TargetDispositionStore {
    pub async fn settle_existing_data_effect(
        &self,
        peer: &crate::TargetIdentity,
        stage_bootstrap: impl FnOnce(&crate::runtime_target::TargetBootstrapManifest) -> Result<()>,
    ) -> Result<Option<Digest>> {
        let mut preflight = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut preflight).await?;
        let head = current_data_queries::disposition_head(&mut preflight, &peer.target_id).await?;
        preflight.rollback().await.map_err(database_error)?;
        if head.is_none() {
            return Ok(None);
        }
        let key = self
            .runtime_target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let agent = RuntimeWireVerifier::from_public_key_bytes(&key).map_err(|_| unavailable())?;
        let id = |value: &str| Uuid::parse_str(value).map_err(|_| unavailable());
        let Some(data) = self
            .data_refresh_installation()?
            .read_native_for_settlement(
                id(&self.participant)?,
                id(&self.privacy)?,
                id(&peer.target_id)?,
                &self.runtime_control,
                &agent,
            )?
        else {
            return Ok(None);
        };
        let Some(lineage) = data.native.lineage() else {
            return Ok(None);
        };
        let capsule = data.native.capsule();
        let digest = capsule.digest().map_err(|_| unavailable())?;
        let previous = capsule
            .previous_capsule_digest
            .as_ref()
            .ok_or_else(unavailable)?;
        let token = self
            .runtime_control
            .verify_activation_token(data.native.activation_token())
            .map_err(|_| unavailable())?;
        let effect = VerifiedDataRefreshEffect::verify(
            &self.runtime_control,
            &agent,
            &data.manifest.agent_signer_id,
            previous,
            &token.xds_version_digest,
            data.native.signed_capsule().to_vec(),
            data.native.activation_token().to_vec(),
            data.native.activation_receipt().to_vec(),
            lineage.clone(),
        )
        .map_err(|_| unavailable())?;
        let bootstrap = data
            .manifest
            .target_disposition
            .as_ref()
            .ok_or_else(unavailable)?;
        let (base, _) = lineage
            .verify_historical_base(&self.runtime_control, capsule)
            .map_err(|_| unavailable())?;
        if base.digest().map_err(|_| unavailable())? != bootstrap.source.capsule_digest {
            return Err("native data settlement original custody differs".into());
        }
        let source = serde_json::to_value(&bootstrap.source).map_err(|_| unavailable())?;
        let ptv = capsule.artifact_components.iter().find(|c| {
            c.component_id == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
        });
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        self.lock_fact_disposition_roots(&mut tx, &peer.target_id)
            .await?;
        let active = current_data_queries::active_digest(&mut tx, &peer.target_id).await?;
        if active == format!("sha256:{}", digest.as_str()) {
            tx.rollback().await.map_err(database_error)?;
            return Ok(None);
        }
        if active != format!("sha256:{}", previous.as_str()) {
            return Err("native data settlement predecessor differs".into());
        }
        let head = current_data_queries::disposition_head(&mut tx, &peer.target_id)
            .await?
            .ok_or_else(unavailable)?;
        if head["action"] == "Withdraw" {
            self.lock_renewal_refresh_head(&mut tx, peer, &head).await?;
        } else if !head_requires_serving_validation(
            head.get("action").and_then(|v| v.as_str()),
            head.get("source"),
            None,
        ) {
            return Err("native data settlement disposition differs".into());
        }
        if head.get("source") != Some(&source)
            || self.bootstrap_identity(&mut tx, peer).await? != bootstrap.target
        {
            return Err("native data settlement disposition differs".into());
        }
        if data.bootstrap_recovery {
            // Held original disposition/source roots authorize metadata recovery
            // only. The target authenticates its matching committed receipt.
            stage_bootstrap(&data.manifest)?;
            tx.rollback().await.map_err(database_error)?;
            return Err(TARGET_DISPOSITION_BUSY.into());
        }
        let proof = serde_json::json!({
            "version":1, "purpose":"NATIVE_EFFECT_SETTLEMENT",
            "transactionId":current_data_queries::transaction_id(&mut tx).await?,
            "targetId":peer.target_id, "source":source,
            "capsuleDigest":digest, "capsuleValidUntilNs":capsule.hard_expiry_ns.to_string(),
            "policyGenerationDigest":capsule.policy_bundle_digest,
            "identityManifestDigest":capsule.identity_snapshot_manifest_digest,
            "ptvIndexDigest":ptv.map(|component| &component.content_digest),
            "originalReceiptDigest":Digest::of(effect.activation_receipt()),
            "originalTokenDigest":Digest::of(effect.activation_token())
        });
        insert_observation(
            &mut tx,
            id(&self.participant)?,
            id(&self.privacy)?,
            id(&bootstrap.source.original_work_id)?,
            &effect,
            ptv.map(|component| &component.content_digest),
            &proof,
        )
        .await?;
        tx.commit().await.map_err(database_error)?;
        Ok(Some(digest))
    }
}
