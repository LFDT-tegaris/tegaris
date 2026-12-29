//! Bounded delivery of a mined journal source, never transaction submission.
use super::*;
use base64ct::{Base64, Encoding};
use openpc_fact_service::{FactSignatureVerifier, ptv::PtvAdmissionResult};
use openpc_multi_rpc::journal::{PtvCandidatePin, VerifiedPtvJournalCandidate};

pub(super) struct PtvAdmissionPublisher {
    client: reqwest::Client,
    url: reqwest::Url,
    token: String,
    signer: Signer,
    pin: PtvCandidatePin,
    facts: FactSignatureVerifier,
}
impl PtvAdmissionPublisher {
    pub(super) fn from_environment(
        config: &TargetConfig,
        manifest: &TargetBootstrapManifest,
    ) -> TargetResult<Self> {
        let mut url = reqwest::Url::parse(&required("OPENPC_TARGET_PTV_FACT_URL")?)
            .map_err(|_| "PTV Fact endpoint rejected")?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err("PTV Fact endpoint rejected".into());
        }
        url.set_path("/internal/v1/ptv/admissions");
        let token = fs::read_to_string(required("OPENPC_TARGET_PTV_FACT_TOKEN_FILE")?)
            .map_err(|_| "PTV Fact transport credential unavailable")?;
        let token = token.trim();
        if token.is_empty() || token.len() > 4096 || !token.bytes().all(|v| v.is_ascii_graphic()) {
            return Err("PTV Fact transport credential rejected".into());
        }
        let signer = Signer::from_secret_bytes(read_key(&config.agent_key_file)?)
            .map_err(|_| "PTV source signer unavailable")?;
        let pin = PtvCandidatePin {
            participant_id: manifest.participant_id.clone(),
            privacy_domain_id: manifest.privacy_domain_id.clone(),
            runtime_target_id: manifest.target_runtime_id.clone(),
            agent_public_key: signer.verifier().public_key_bytes(),
        };
        let facts = FactSignatureVerifier::from_key_identifier(
            &manifest.fact_verify_key_id,
            &manifest.fact_verify_key,
        )
        .map_err(|_| "PTV Fact verification trust rejected")?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|error| {
                eprintln!("{}", serde_json::json!({"event":"ptv_http_client_initialization_failed","reason":error.to_string(),"source":std::error::Error::source(&error).map(ToString::to_string)}));
                "PTV Fact transport unavailable"
            })?;
        Ok(Self {
            client,
            url,
            token: token.into(),
            signer,
            pin,
            facts,
        })
    }

    // Continue only after durable ACK. Keep the recovery loop responsive,
    // including when an upstream operation is still being reconciled.
    pub(super) async fn drain_pending(
        &self,
        submissions: &openpc_broker::write_dispatch::SubmissionBroker,
        cursor: &mut u64,
    ) -> RuntimeResult<()> {
        let started = std::time::Instant::now();
        for _ in 0..16 {
            if !self.publish_next(submissions, cursor).await?
                || started.elapsed() >= std::time::Duration::from_secs(1)
            {
                break;
            }
        }
        Ok(())
    }

    async fn publish_next(
        &self,
        submissions: &openpc_broker::write_dispatch::SubmissionBroker,
        cursor: &mut u64,
    ) -> RuntimeResult<bool> {
        let (position, cose) = submissions.next_signed_ptv_candidate(
            *cursor,
            &self.signer,
            &self.pin,
            wall_clock_ns()? / 1_000_000,
        )?;
        let Some(cose) = cose else {
            *cursor = position;
            return Ok(false);
        };
        let source =
            VerifiedPtvJournalCandidate::verify(&cose, &self.pin, wall_clock_ns()? / 1_000_000)?;
        let operation = uuid::Uuid::now_v7().to_string();
        let mut response = self
            .client
            .post(self.url.clone())
            .bearer_auth(&self.token)
            .header("openpc-api-version", "1")
            .header(
                "openpc-participant-id",
                format!("urn:openpc:participant:{}", self.pin.participant_id),
            )
            .header(
                "openpc-privacy-domain-id",
                format!("urn:openpc:privacy-domain:{}", self.pin.privacy_domain_id),
            )
            .header("x-request-id", &operation)
            .header("x-correlation-id", &operation)
            .header(
                "x-openpc-action-intent",
                openpc_fact_service::ptv::ADMISSION_ACTION_INTENT,
            )
            .header(
                "openpc-action-intent-digest",
                openpc_fact_service::ptv::ADMISSION_ACTION_DIGEST,
            )
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(
                    &serde_json::json!({"candidateCoseBase64":Base64::encode_string(&cose)}),
                )
                .map_err(|_| RuntimeError::InvalidInput)?,
            )
            .send()
            .await
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if !response.status().is_success() {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
        {
            if bytes.len().saturating_add(chunk.len())
                > pc_runtime_types::ptv_fact_schema::PTV_ADMISSION_REPLY_MAX_BYTES
            {
                return Err(RuntimeError::BudgetExhausted);
            }
            bytes.extend_from_slice(&chunk);
        }
        let result: PtvAdmissionResult =
            serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidAuthorization)?;
        let acknowledged = if let Some(original) = &result.original_source {
            if original.cose_base64.len()
                > pc_runtime_types::ptv_fact_schema::PTV_SOURCE_MAX_BYTES.div_ceil(3) * 4
                || original.verified_at_ms > wall_clock_ns()? / 1_000_000
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
            let bytes = Base64::decode_vec(&original.cose_base64)
                .map_err(|_| RuntimeError::InvalidAuthorization)?;
            if Base64::encode_string(&bytes) != original.cose_base64 {
                return Err(RuntimeError::InvalidAuthorization);
            }
            let original =
                VerifiedPtvJournalCandidate::verify(&bytes, &self.pin, original.verified_at_ms)?;
            if !original.same_submission_and_inclusion(&source) {
                return Err(RuntimeError::InvalidAuthorization);
            }
            original
        } else {
            source
        };
        let receipt = self
            .facts
            .verify_ptv_admission_receipt(&result.receipt, &acknowledged)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        submissions.acknowledge_ptv_admission(&acknowledged, &receipt)?;
        *cursor = position;
        eprintln!(
            "{}",
            serde_json::json!({"event":"ptv_source_admitted", "operationId":operation,
            "targetId":self.pin.runtime_target_id,"sourceSequence":position})
        );
        Ok(true)
    }
}
