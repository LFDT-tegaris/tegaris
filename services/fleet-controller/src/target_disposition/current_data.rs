//! Fresh source custody for an installed PTV capsule. Historical activation
//! proof bytes remain untouched; no new capsule is created for this read.
use super::fact_custody::{PreparedDispositionSource, finish_fact_commit};
use super::*;
use crate::runtime_data_refresh::PreparedDataSources;
use openpc_fact_service::{
    PtvPublicationLease, source_authority::retained::RetainedFactCommitFence,
};
use openpc_runtime_agent::RuntimeWireVerifier;
use uuid::Uuid;

fn at(stage: &'static str, error: String) -> String {
    if error == TARGET_DISPOSITION_BUSY
        || error == crate::runtime_data_refresh::CURRENT_DATA_EXPIRED
    {
        error
    } else {
        format!("current data {stage}: {error}")
    }
}

pub(super) struct PreparedCurrentData<'a> {
    data: PreparedDataSources,
    prepared: PreparedDispositionSource<'a>,
    installation: &'a crate::runtime_data_refresh::DataRefreshInstallation,
}
pub(super) struct HeldCurrentData {
    pub(super) ptv: Option<PtvPublicationLease>,
    pub(super) facts: Option<RetainedFactCommitFence>,
}
pub(super) struct RetainedCurrentData {
    proof: serde_json::Value,
    held: HeldCurrentData,
}
impl RetainedCurrentData {
    pub(super) fn proof(&self) -> &serde_json::Value {
        &self.proof
    }
    pub(super) async fn revalidate(&mut self) -> Result<()> {
        self.held.revalidate().await
    }
    pub(super) async fn release(self) -> Result<()> {
        self.held.release().await
    }
}
impl HeldCurrentData {
    pub(super) async fn revalidate(&mut self) -> Result<()> {
        if let Some(ptv) = &mut self.ptv {
            ptv.revalidate().await.map_err(|_| unavailable())?;
        }
        if let Some(facts) = &mut self.facts {
            facts.revalidate().await.map_err(|_| unavailable())?;
        }
        Ok(())
    }
    pub(super) async fn release(mut self) -> Result<()> {
        let validation = self.revalidate().await;
        let ptv_release = match self.ptv {
            Some(ptv) => ptv.release().await.map_err(|_| unavailable()),
            None => Ok(()),
        };
        let fact_release = finish_fact_commit(self.facts).await;
        validation?;
        ptv_release?;
        fact_release
    }
}
impl TargetDispositionStore {
    pub(super) async fn prepare_current_data<'a>(
        &'a self,
        peer: &crate::TargetIdentity,
        successor: Option<&serde_json::Value>,
    ) -> Result<Option<PreparedCurrentData<'a>>> {
        // Read classification without holding row locks during native/Fact preparation.
        // The actual head, peer and sources are revalidated in the caller's transaction.
        let mut tx = self.pool.begin().await.map_err(|_| unavailable())?;
        self.context(&mut tx).await?;
        let head = current_data_queries::serving_data_head(&mut tx, &peer.target_id).await?;
        tx.rollback().await.map_err(|_| unavailable())?;
        let Some(head) = head else { return Ok(None) };
        if !head_requires_serving_validation(
            head.get("action").and_then(|v| v.as_str()),
            head.get("source"),
            successor,
        ) {
            return Ok(None);
        }
        self.prepare_installed_current_data(peer).await.map(Some)
    }

    /// Renewal may be fenced by its own withdrawal. Installed cryptographic
    /// data remains independently verifiable; preparation never grants serving.
    pub(super) async fn prepare_installed_current_data<'a>(
        &'a self,
        peer: &crate::TargetIdentity,
    ) -> Result<PreparedCurrentData<'a>> {
        let installation = self
            .data_refresh_installation
            .as_ref()
            .ok_or_else(unavailable)?;
        let agent_key = self
            .runtime_target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let agent =
            RuntimeWireVerifier::from_public_key_bytes(&agent_key).map_err(|_| unavailable())?;
        let id = |value: &str| Uuid::parse_str(value).map_err(|_| unavailable());
        let data = installation
            .prepare_installed(
                id(&self.participant)?,
                id(&self.privacy)?,
                id(&peer.target_id)?,
                &self.runtime_control,
                &agent,
            )
            .await
            .map_err(|error| at("native preparation", error))?
            .ok_or_else(unavailable)?;
        let prepared = self
            .prepare_policy_data_sources(
                data.native.capsule(),
                data.native.artifacts(),
                data.native.lineage(),
            )
            .await
            .map_err(|error| at("policy sources", error))?;
        Ok(PreparedCurrentData {
            data,
            prepared,
            installation,
        })
    }
    pub(super) async fn prepare_policy_data_sources<'a>(
        &'a self,
        capsule: &openpc_runtime_agent::RuntimeCapsule,
        artifacts: &std::collections::BTreeMap<Digest, Vec<u8>>,
        lineage: Option<&openpc_runtime_agent::data_refresh::DataRefreshLineage>,
    ) -> Result<PreparedDispositionSource<'a>> {
        let installation = self
            .data_refresh_installation
            .as_ref()
            .ok_or_else(unavailable)?;
        Ok(
            if capsule.policy_fact_state_digest
                != Digest::of(openpc_runtime_agent::indexer_custody::NO_FACT_PUBLICATION)
            {
                PreparedDispositionSource::FactBound {
                    reader: installation.facts(),
                    prepared: Box::new(
                        self.prepare_target_fact_custody_with_lineage(
                            installation.facts(),
                            installation.fact_trust(),
                            capsule,
                            artifacts,
                            5000,
                            lineage,
                        )
                        .await?,
                    ),
                }
            } else {
                PreparedDispositionSource::FactFree {
                    actor_scope: self.fact_free_restore_scope(
                        capsule,
                        artifacts,
                        installation.fact_trust().installed_authority_signer_id,
                    )?,
                }
            },
        )
    }
}
impl PreparedCurrentData<'_> {
    pub(super) async fn retain(
        &self,
        store: &TargetDispositionStore,
        tx: &mut Transaction<'_, Postgres>,
        binding: &serde_json::Value,
    ) -> Result<RetainedCurrentData> {
        let native = &self.data.native;
        let capsule = native.capsule();
        let (base, _) = match native.lineage() {
            Some(lineage) => lineage
                .verify_historical_base(&store.runtime_control, capsule)
                .map_err(|_| unavailable())?,
            None => (
                capsule.clone(),
                store
                    .runtime_control
                    .verify_activation_token(native.activation_token())
                    .map_err(|_| unavailable())?,
            ),
        };
        let source = binding.get("source").ok_or_else(unavailable)?;
        let bootstrap = self
            .data
            .manifest
            .target_disposition
            .as_ref()
            .ok_or_else(unavailable)?;
        if source != &serde_json::to_value(&bootstrap.source).map_err(|_| unavailable())? {
            return Err("current data original source differs".into());
        }
        if source.get("capsule_digest")
            != Some(&serde_json::json!(
                base.digest().map_err(|_| unavailable())?
            ))
        {
            return Err("current data policy base differs".into());
        }
        let installed_ptv = capsule.artifact_components.iter().find(|component| {
            component.component_id == openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
        });
        if installed_ptv.map(|component| &component.content_digest)
            != self
                .data
                .publication
                .as_ref()
                .map(|publication| publication.index().digest())
        {
            return Err("current data PTV head differs".into());
        }
        store
            .lock_fact_disposition_roots(tx, &capsule.target_runtime_id)
            .await?;
        store
            .require_recorded_data(tx, &self.data)
            .await
            .map_err(|error| at("recorded native effect", error))?;
        current_data_queries::require_installed_head(
            tx,
            capsule,
            &store
                .runtime_control
                .verify_activation_token(native.activation_token())
                .map_err(|_| unavailable())?
                .xds_version_digest,
        )
        .await
        .map_err(|error| at("installed head", error))?;
        let mut sources = self
            .prepared
            .lock(store, tx, &capsule.target_runtime_id)
            .await
            .map_err(|error| at("source lock", error))?;
        let transaction = current_data_queries::transaction_id(sources.transaction()).await?;
        let mut proof = serde_json::json!({"version":1,"transactionId":transaction,"targetId":capsule.target_runtime_id,
            "source":source,"capsuleDigest":capsule.digest().map_err(|_| unavailable())?,
            "capsuleValidUntilNs":capsule.hard_expiry_ns.to_string(),"policyGenerationDigest":capsule.policy_bundle_digest,
            "identityManifestDigest":capsule.identity_snapshot_manifest_digest,"sourceMode":"FACT_FREE",
            "originalReceiptDigest":Digest::of(native.activation_receipt()),"originalTokenDigest":Digest::of(native.activation_token()),
            "ptvIndexDigest":self.data.publication.as_ref().map(|publication| publication.index().digest())});
        self.prepared.actor_scope().bind_proof(&mut proof)?;
        sources.bind_proof(&mut proof)?;
        store
            .lock_current_sources_with_data(
                sources.transaction(),
                &capsule.target_runtime_id,
                source,
                &proof,
                "REFRESH",
                Some(&self.data),
            )
            .await
            .map_err(|error| at("current source validation", error))?;
        let live = sources
            .acquire()
            .await
            .map_err(|error| at("source acquisition", error))?;
        let facts = live
            .into_commit_fence()
            .await
            .map_err(|error| at("source commit fence", error))?;
        let ptv = match &self.data.publication {
            Some(publication) if crate::runtime_data_refresh::expired_index(publication)? => None,
            Some(publication) => Some(
                self.installation
                    .facts()
                    .retain_installed_ptv_publication(publication.index(), 5000)
                    .await
                    .map_err(|_| "current data PTV publication lease unavailable".to_owned())?,
            ),
            None => None,
        };
        let mut held = RetainedCurrentData {
            proof,
            held: HeldCurrentData { ptv, facts },
        };
        held.revalidate().await?;
        Ok(held)
    }
}
