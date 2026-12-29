//! PTV-specific orchestration through existing authentication, qualified source,
//! Fact Store, signing and immutable shard publication owners.
use crate::{
    DurableAdmissionOutcome, FactStore, FactStoreError, PurposeBoundFactSigner,
    candidate_feed::{CandidateFeedError, CandidateReadScope},
    source_authority::{
        AuthorizedPtvPublication, FactSourceAuthority, ObservedPtvAdmission,
        PreparedPtvObservation, SourceAuthorityError,
    },
    workload_authority::{FactIdentityTrust, FactWorkloadAuthenticator, WorkloadAuthorityError},
};
use openpc_multi_rpc::{
    journal::{PtvCandidatePin, VerifiedPtvJournalCandidate},
    provider_connection::ConnectionRegistry,
};
use pc_policy_core::identity_context::RuntimeIdentityContext;
use std::path::Path;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

pub const ADMISSION_ACTION_INTENT: &str = "ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1";
pub const ADMISSION_ACTION_DIGEST: &str =
    "sha256:1e0f1ff216ab9a4d35b7467f767710e05e827dc8e40943aa35d6719298c5ac2a";

#[derive(Debug, thiserror::Error)]
pub enum PtvAdmissionError {
    #[error("PTV candidate authentication rejected")]
    Candidate,
    #[error(transparent)]
    CandidateSource(#[from] CandidateFeedError),
    #[error(transparent)]
    Source(#[from] SourceAuthorityError),
    #[error(transparent)]
    Workload(#[from] WorkloadAuthorityError),
    #[error(transparent)]
    Store(#[from] FactStoreError),
}
impl PtvAdmissionError {
    fn database_error(&self) -> Option<&sqlx::Error> {
        match self {
            Self::Store(FactStoreError::Database(error)) => Some(error),
            Self::Source(SourceAuthorityError::Database(error))
            | Self::Store(FactStoreError::PtvSource(SourceAuthorityError::Database(error))) => {
                Some(error)
            }
            Self::Workload(WorkloadAuthorityError::Database(error)) => Some(error),
            Self::Source(SourceAuthorityError::Workload(WorkloadAuthorityError::Database(
                error,
            )))
            | Self::Store(FactStoreError::PtvSource(SourceAuthorityError::Workload(
                WorkloadAuthorityError::Database(error),
            ))) => Some(error),
            _ => None,
        }
    }
    pub fn sql_state(&self) -> Option<String> {
        self.database_error()?
            .as_database_error()?
            .code()
            .map(|value| value.into_owned())
    }
    pub fn guard_code(&self) -> Option<&str> {
        let message = self.database_error()?.as_database_error()?.message();
        (message.len() <= 120
            && (message.starts_with("OPENPC_") || message.starts_with("PC-"))
            && message
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')))
        .then_some(message)
    }
    pub fn classification(&self) -> &'static str {
        match self {
            Self::Candidate => "candidate_authentication",
            Self::CandidateSource(_) => "candidate_source",
            Self::Source(error) | Self::Store(FactStoreError::PtvSource(error)) => match error {
                SourceAuthorityError::Binding => "source_configuration",
                SourceAuthorityError::Changed => "source_changed",
                SourceAuthorityError::Expired => "source_expired",
                SourceAuthorityError::Identity => "source_identity",
                SourceAuthorityError::Database(_) => "source_database",
                SourceAuthorityError::Workload(error) => workload_classification(error),
            },
            Self::Workload(error) => workload_classification(error),
            Self::Store(FactStoreError::PtvPredecessorChanged) => "refresh_predecessor_changed",
            Self::Store(_) => "fact_custody",
        }
    }
}
fn workload_classification(error: &WorkloadAuthorityError) -> &'static str {
    match error {
        WorkloadAuthorityError::Authentication => "workload_authentication",
        WorkloadAuthorityError::Authority => "workload_authority",
        WorkloadAuthorityError::Expired => "workload_expired",
        WorkloadAuthorityError::Database(_) => "workload_database",
    }
}
#[derive(Clone, Copy)]
enum AdmissionStage {
    Prepare,
    Observe,
    Reacquire,
    Admit,
    Receipt,
}
impl AdmissionStage {
    fn wire(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::Observe => "observe",
            Self::Reacquire => "reacquire",
            Self::Admit => "admit",
            Self::Receipt => "receipt",
        }
    }
    fn failed(self, started: Instant, error: &PtvAdmissionError) {
        eprintln!(
            "{}",
            serde_json::json!({"event":"ptv_admission_stage_failed",
            "stage":self.wire(),"elapsedMs":started.elapsed().as_millis(),
            "classification":error.classification(),"sqlState":error.sql_state(),"guard":error.guard_code()})
        );
    }
}

pub struct PtvFactBridge<'a> {
    pub sources: &'a FactSourceAuthority,
    pub authenticator: &'a FactWorkloadAuthenticator,
    pub identity_trust: &'a FactIdentityTrust,
    pub facts: &'a FactStore,
    pub signer: &'a PurposeBoundFactSigner,
    pub providers: &'a ConnectionRegistry,
    pub provider_directory: &'a Path,
    pub artifact_directory: &'a Path,
}
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvAdmissionResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_source: Option<PtvStoredSource>,
    pub outcome: DurableAdmissionOutcome,
    pub receipt: crate::PtvAdmissionReceipt,
}
/// Returned only for durable-source callers. Receipt verification must bind
/// these stored bytes before the historical verification instant is trusted.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvStoredSource {
    pub cose_base64: String,
    pub verified_at_ms: u64,
}
impl PtvFactBridge<'_> {
    pub async fn maintain(
        &self,
        context: RuntimeIdentityContext,
        profile_id: &str,
        pin: &PtvCandidatePin,
    ) -> Result<(), PtvAdmissionError> {
        let source = self.acquire(context.clone(), profile_id, pin).await?;
        let scope = source.scope().clone();
        let covered = source.profile.version == 2;
        let digest = source.source_digest.clone();
        // Release Control before the next authentication publishes Identity.
        source.close().await?;
        if !self.facts.ptv_index_due(&scope, covered, &digest).await? {
            return Ok(());
        }
        if covered {
            self.publish_index(context, profile_id, pin).await?;
            return Ok(());
        }
        let mut source = self.acquire(context.clone(), profile_id, pin).await?;
        let retained = self
            .facts
            .retained_ptv_sources(&mut source, pin, &self.signer.verifier())
            .await?;
        // Preparation releases Control before any external observation. Bound
        // concurrent work to the four selected records and serialize commits.
        let plans = source.prepare_retained(retained).await?;
        let snapshots = match plans.first() {
            Some(plan) => plan.snapshots(self.providers, self.provider_directory).await?,
            None => Vec::new(),
        };
        let snapshots = &snapshots;
        let observed = futures::future::try_join_all(plans.into_iter().map(|plan| async move {
            timeout_at(
                plan.operation_deadline(),
                plan.observe(snapshots),
            )
            .await
            .map_err(|_| SourceAuthorityError::Expired)?
        }))
        .await?;
        if !observed.is_empty() {
            let mut source = self.acquire(context.clone(), profile_id, pin).await?;
            for item in observed {
                self.facts
                    .admit_ptv(&mut source, item, self.signer, self.artifact_directory, pin)
                    .await?;
            }
            source.close().await?;
        }
        self.publish_index(context, profile_id, pin).await?;
        Ok(())
    }
    async fn observe_and_reacquire(
        &self,
        plan: PreparedPtvObservation,
        context: RuntimeIdentityContext,
        profile_id: &str,
        pin: &PtvCandidatePin,
    ) -> Result<(AuthorizedPtvPublication, ObservedPtvAdmission), PtvAdmissionError> {
        let started = Instant::now();
        let deadline = plan.operation_deadline();
        let snapshots = plan.snapshots(self.providers, self.provider_directory).await?;
        let observed = timeout_at(
            deadline,
            plan.observe(&snapshots),
        )
        .await
        .map_err(|_| PtvAdmissionError::Source(SourceAuthorityError::Expired))
        .and_then(|result| result.map_err(PtvAdmissionError::from))
        .inspect_err(|error| AdmissionStage::Observe.failed(started, error))?;
        let started = Instant::now();
        let source = timeout_at(
            observed.operation_deadline(),
            self.acquire(context, profile_id, pin),
        )
        .await
        .map_err(|_| PtvAdmissionError::Source(SourceAuthorityError::Expired))
        .and_then(|result| result)
        .inspect_err(|error| AdmissionStage::Reacquire.failed(started, error))?;
        Ok((source, observed))
    }
    async fn acquire(
        &self,
        context: RuntimeIdentityContext,
        profile_id: &str,
        pin: &PtvCandidatePin,
    ) -> Result<AuthorizedPtvPublication, PtvAdmissionError> {
        let participant =
            Uuid::try_parse(&context.participant_id).map_err(|_| PtvAdmissionError::Candidate)?;
        let privacy = Uuid::try_parse(&context.privacy_domain_id)
            .map_err(|_| PtvAdmissionError::Candidate)?;
        // Authentication publishes Identity state and must precede Control locks.
        let authentication = self.authenticator.authenticate(context).await?;
        let read_scope = CandidateReadScope::new(participant, privacy, Uuid::now_v7())?;
        Ok(self
            .sources
            .acquire_ptv(
                &read_scope,
                profile_id,
                pin,
                authentication,
                self.identity_trust,
            )
            .await?)
    }
    pub async fn consume(
        &self,
        context: RuntimeIdentityContext,
        profile_id: &str,
        pin: &PtvCandidatePin,
        cose: &[u8],
    ) -> Result<PtvAdmissionResult, PtvAdmissionError> {
        if context.participant_id != pin.participant_id
            || context.privacy_domain_id != pin.privacy_domain_id
            || context.target_runtime_id != pin.runtime_target_id
        {
            return Err(PtvAdmissionError::Candidate);
        }
        let now = crate::source_authority::now_ns()? / 1_000_000;
        let candidate = VerifiedPtvJournalCandidate::verify(cose, pin, now)
            .map_err(|_| PtvAdmissionError::Candidate)?;
        let source_cose = candidate.original_cose().to_vec();
        let source_verified_at = candidate.verified_at_ms();
        let mut source = self.acquire(context.clone(), profile_id, pin).await?;
        if let Some(result) = self
            .facts
            .resolve_ptv_admission(&mut source, &candidate, pin, &self.signer.verifier())
            .await?
        {
            source.close().await?;
            return Ok(result);
        }
        let started = Instant::now();
        let plan = source
            .prepare_candidate(candidate)
            .await
            .map_err(PtvAdmissionError::from)
            .inspect_err(|error| AdmissionStage::Prepare.failed(started, error))?;
        let (mut source, observed) = self
            .observe_and_reacquire(plan, context, profile_id, pin)
            .await?;
        let started = Instant::now();
        let outcome = self
            .facts
            .admit_ptv(
                &mut source,
                observed,
                self.signer,
                self.artifact_directory,
                pin,
            )
            .await
            .map_err(PtvAdmissionError::from)
            .inspect_err(|error| AdmissionStage::Admit.failed(started, error))?;
        let candidate = VerifiedPtvJournalCandidate::verify(&source_cose, pin, source_verified_at)
            .map_err(|_| PtvAdmissionError::Candidate)?;
        let started = Instant::now();
        let mut result = self
            .facts
            .resolve_ptv_admission(&mut source, &candidate, pin, &self.signer.verifier())
            .await
            .map_err(PtvAdmissionError::from)
            .inspect_err(|error| AdmissionStage::Receipt.failed(started, error))?
            .ok_or(crate::FactStoreError::Lifecycle)?;
        result.outcome = outcome;
        source.close().await?;
        Ok(result)
    }

    /// The exact same scoped publication owner handles empty and populated
    /// state. It never needs a future transaction, human RPC lease or fixture.
    async fn publish_index(
        &self,
        context: RuntimeIdentityContext,
        profile_id: &str,
        pin: &PtvCandidatePin,
    ) -> Result<(), PtvAdmissionError> {
        let mut source = self.acquire(context.clone(), profile_id, pin).await?;
        let proof = if source.profile.version == 2 {
            let scope = source.scope().clone();
            source.close().await?;
            let plan = self
                .facts
                .coverage_plan(&scope, &self.signer.verifier())
                .await?;
            let detached = self.acquire(context.clone(), profile_id, pin).await?;
            let observed = detached
                .observe_coverage(&plan.anchors, self.providers, self.provider_directory)
                .await?;
            source = self.acquire(context, profile_id, pin).await?;
            if source.scope() != &scope {
                return Err(PtvAdmissionError::Candidate);
            }
            if plan.clean.is_some() {
                self.facts
                    .renew_coverage(&mut source, self.signer, plan, observed)
                    .await?;
                source.close().await?;
                return Ok(());
            }
            Some((plan, observed))
        } else {
            None
        };
        self.facts
            .publish_ptv_index(&mut source, self.signer, proof)
            .await?;
        source.close().await?;
        Ok(())
    }
}
