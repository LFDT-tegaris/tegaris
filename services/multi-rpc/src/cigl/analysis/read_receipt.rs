//! Purpose-separated unsigned-read analysis. Verification preserves historical
//! evidence; current job/source owners separately authorize import and review.
use super::ObservedReadMethodAnalysis;
use pc_policy_core::cigl::analysis::MethodAnalysisV1;
use pc_runtime_types::{
    Digest, PurposeSigner, PurposeVerifier, RuntimeError, RuntimeResult, SignedEnvelope,
    canonical_bytes,
};
use serde::{Deserialize, Serialize};

pub const PURPOSE: &str = "openpc:cigl-eth-call-analysis:v2";
pub const MAX_BYTES: usize = super::receipt::MAX_BYTES;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ReadExecutionKind {
    #[serde(rename = "ETH_CALL")]
    EthCall,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadMethodAnalysisReceipt {
    schema: String,
    execution_kind: ReadExecutionKind,
    execution_context_version: String,
    analysis_id: String,
    target_runtime_id: String,
    capsule_digest: Digest,
    call_intent_digest: Digest,
    execution_context_digest: Digest,
    observed_at_ms: u64,
    analysis: MethodAnalysisV1,
}

/// Construct from the authoritative V2 job, never the uploaded receipt.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadAnalysisJobExpectation {
    pub execution_kind: ReadExecutionKind,
    pub execution_context_version: String,
    pub analysis_id: String,
    pub target_runtime_id: String,
    pub capsule_digest: Digest,
    pub call_intent_digest: Digest,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub workload_id: String,
    pub root_runtime_binding_id: String,
    pub root_contract_method_policy_id: String,
    pub policy_generation_digest: Digest,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Closed dispatch for existing internal verifier commands. Legacy input has
/// no discriminator and still rejects every new read-only field.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum AnalysisJobBindings {
    Signed(super::receipt::AnalysisJobExpectation),
    Read(ReadAnalysisJobExpectation),
}

pub enum VerifiedAnalysisReceipt {
    Signed(super::receipt::VerifiedMethodAnalysisReceipt),
    Read(VerifiedReadMethodAnalysisReceipt),
}

impl AnalysisJobBindings {
    pub fn verify_for_job(
        &self,
        bytes: &[u8],
        key: &[u8],
        now: u64,
    ) -> RuntimeResult<VerifiedAnalysisReceipt> {
        match self {
            Self::Signed(expected) => {
                super::receipt::MethodAnalysisReceipt::verify_for_job(bytes, key, expected, now)
                    .map(VerifiedAnalysisReceipt::Signed)
            }
            Self::Read(expected) => {
                ReadMethodAnalysisReceipt::verify_for_job(bytes, key, expected, now)
                    .map(VerifiedAnalysisReceipt::Read)
            }
        }
    }
}

impl VerifiedAnalysisReceipt {
    pub fn analysis(&self) -> &MethodAnalysisV1 {
        match self {
            Self::Signed(receipt) => receipt.analysis(),
            Self::Read(receipt) => receipt.analysis(),
        }
    }
    pub fn digest(&self) -> &Digest {
        match self {
            Self::Signed(receipt) => receipt.digest(),
            Self::Read(receipt) => receipt.digest(),
        }
    }
    pub fn observed_at_ms(&self) -> u64 {
        match self {
            Self::Signed(receipt) => receipt.observed_at_ms(),
            Self::Read(receipt) => receipt.observed_at_ms(),
        }
    }
}

pub struct VerifiedReadMethodAnalysisReceipt {
    receipt: ReadMethodAnalysisReceipt,
    digest: Digest,
}

impl VerifiedReadMethodAnalysisReceipt {
    pub fn analysis(&self) -> &MethodAnalysisV1 {
        &self.receipt.analysis
    }
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
    pub fn observed_at_ms(&self) -> u64 {
        self.receipt.observed_at_ms
    }
    pub fn call_intent_digest(&self) -> &Digest {
        &self.receipt.call_intent_digest
    }
    pub fn execution_context_digest(&self) -> &Digest {
        &self.receipt.execution_context_digest
    }
}

fn uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| id.get_version_num() == 7 && id.to_string() == value)
}

impl ObservedReadMethodAnalysis {
    pub fn into_receipt(
        self,
        analysis_id: &str,
        target_runtime_id: &str,
        capsule_digest: &Digest,
        signer: &PurposeSigner,
    ) -> RuntimeResult<Vec<u8>> {
        if !uuid(analysis_id)
            || !uuid(target_runtime_id)
            || self.observed_at_ms == 0
            || [
                capsule_digest,
                &self.call_intent_digest,
                &self.execution_context_digest,
            ]
            .into_iter()
            .any(|digest| digest == &Digest::of([]))
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.document.validate()?;
        let signed = signer.sign(ReadMethodAnalysisReceipt {
            schema: "2.0".into(),
            execution_kind: ReadExecutionKind::EthCall,
            execution_context_version: "1.0".into(),
            analysis_id: analysis_id.into(),
            target_runtime_id: target_runtime_id.into(),
            capsule_digest: capsule_digest.clone(),
            call_intent_digest: self.call_intent_digest,
            execution_context_digest: self.execution_context_digest,
            observed_at_ms: self.observed_at_ms,
            analysis: self.document,
        })?;
        if signed.purpose != PURPOSE {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let bytes = canonical_bytes(&signed)?;
        if bytes.len() > MAX_BYTES {
            return Err(RuntimeError::BudgetExhausted);
        }
        Ok(bytes)
    }
}

impl ReadMethodAnalysisReceipt {
    pub fn verify_for_job(
        bytes: &[u8],
        trusted_target_key: &[u8],
        expected: &ReadAnalysisJobExpectation,
        now_ms: u64,
    ) -> RuntimeResult<VerifiedReadMethodAnalysisReceipt> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(RuntimeError::BudgetExhausted);
        }
        let signed: SignedEnvelope<Self> =
            serde_json::from_slice(bytes).map_err(|_| RuntimeError::InvalidInput)?;
        if canonical_bytes(&signed)? != bytes {
            return Err(RuntimeError::CanonicalEncoding);
        }
        PurposeVerifier::from_sec1_bytes(PURPOSE, trusted_target_key)?.verify(&signed)?;
        let receipt = signed.claims;
        let analysis = &receipt.analysis;
        analysis.validate()?;
        if receipt.schema != "2.0"
            || receipt.execution_kind != expected.execution_kind
            || receipt.execution_context_version != "1.0"
            || expected.execution_context_version != "1.0"
            || !uuid(&receipt.analysis_id)
            || !uuid(&receipt.target_runtime_id)
            || receipt.analysis_id != expected.analysis_id
            || receipt.target_runtime_id != expected.target_runtime_id
            || receipt.capsule_digest != expected.capsule_digest
            || receipt.call_intent_digest != expected.call_intent_digest
            || [
                &receipt.capsule_digest,
                &receipt.call_intent_digest,
                &receipt.execution_context_digest,
            ]
            .into_iter()
            .any(|digest| digest == &Digest::of([]))
            || expected.created_at_ms >= expected.expires_at_ms
            || receipt.observed_at_ms < expected.created_at_ms
            || receipt.observed_at_ms >= expected.expires_at_ms
            || receipt.observed_at_ms > now_ms
            || analysis.participant_id != expected.participant_id
            || analysis.privacy_domain_id != expected.privacy_domain_id
            || analysis.workload_id != expected.workload_id
            || analysis.root_runtime_binding_id != expected.root_runtime_binding_id
            || analysis.root_contract_method_policy_id != expected.root_contract_method_policy_id
            || analysis.policy_generation_digest != expected.policy_generation_digest
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(VerifiedReadMethodAnalysisReceipt {
            receipt,
            digest: Digest::of(bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pc_policy_core::cigl::TraceLimits;

    const JOB: &str = "019963de-8824-7000-8000-000000000001";
    const TARGET: &str = "019963de-8824-7000-8000-000000000002";

    fn observed() -> ObservedReadMethodAnalysis {
        // Structural crypto fixture only, never an acquired serving proof.
        ObservedReadMethodAnalysis {
            call_intent_digest: Digest::of(b"call intent"),
            execution_context_digest: Digest::of(b"exact execution context"),
            observed_at_ms: 150,
            document: MethodAnalysisV1 {
                schema_version: "1.0".into(),
                participant_id: JOB.into(),
                privacy_domain_id: TARGET.into(),
                workload_id: format!("urn:openpc:workload:{JOB}"),
                root_contract_method_policy_id: JOB.into(),
                root_runtime_binding_id: TARGET.into(),
                configuration_digest: Digest::of(b"configuration"),
                policy_artifact_digest: Digest::of(b"artifact"),
                policy_generation_digest: Digest::of(b"policy"),
                request_digest: Digest::of(b"request"),
                authority_digest: Digest::of(b"authority"),
                observation_digest: Digest::of(b"observation"),
                observation_context_digest: Digest::of(b"settings"),
                route_witness_set_digest: Digest::of(b"route"),
                anchor_digest: Digest::of(b"anchor"),
                limits: TraceLimits {
                    max_depth: 8,
                    max_frames: 32,
                    max_response_bytes: 100_000,
                    timeout_ms: 5_000,
                },
                interactions: vec![],
            },
        }
    }

    fn expected() -> ReadAnalysisJobExpectation {
        ReadAnalysisJobExpectation {
            execution_kind: ReadExecutionKind::EthCall,
            execution_context_version: "1.0".into(),
            analysis_id: JOB.into(),
            target_runtime_id: TARGET.into(),
            capsule_digest: Digest::of(b"capsule"),
            call_intent_digest: Digest::of(b"call intent"),
            participant_id: JOB.into(),
            privacy_domain_id: TARGET.into(),
            workload_id: format!("urn:openpc:workload:{JOB}"),
            root_runtime_binding_id: TARGET.into(),
            root_contract_method_policy_id: JOB.into(),
            policy_generation_digest: Digest::of(b"policy"),
            created_at_ms: 100,
            expires_at_ms: 200,
        }
    }

    #[test]
    fn read_receipt_keeps_expired_history_non_granting_and_rejects_changed_job_bindings() {
        let signer = PurposeSigner::from_secret_bytes(PURPOSE, [1; 32]).unwrap();
        let capsule = Digest::of(b"capsule");
        let bytes = observed()
            .into_receipt(JOB, TARGET, &capsule, &signer)
            .unwrap();
        let key = signer.verifier().sec1_bytes();
        let receipt =
            ReadMethodAnalysisReceipt::verify_for_job(&bytes, &key, &expected(), 10_000).unwrap();
        assert_eq!(receipt.analysis().interactions.len(), 0);
        assert_eq!(receipt.call_intent_digest(), &Digest::of(b"call intent"));
        assert_eq!(
            receipt.execution_context_digest(),
            &Digest::of(b"exact execution context")
        );
        let changes: [fn(&mut ReadAnalysisJobExpectation); 7] = [
            |e| e.call_intent_digest = Digest::of(b"other call"),
            |e| e.capsule_digest = Digest::of(b"other target generation"),
            |e| e.execution_context_version = "2.0".into(),
            |e| e.workload_id = format!("urn:openpc:workload:{TARGET}"),
            |e| e.policy_generation_digest = Digest::of(b"other policy"),
            |e| e.expires_at_ms = 150,
            |e| e.created_at_ms = 151,
        ];
        for change in changes {
            let mut e = expected();
            change(&mut e);
            assert!(ReadMethodAnalysisReceipt::verify_for_job(&bytes, &key, &e, 10_000).is_err());
        }
    }

    #[test]
    fn read_receipt_rejects_v1_purpose_wrong_trust_noncanonical_and_future_observation() {
        let capsule = Digest::of(b"capsule");
        let signer = PurposeSigner::from_secret_bytes(PURPOSE, [1; 32]).unwrap();
        let key = signer.verifier().sec1_bytes();
        let bytes = observed()
            .into_receipt(JOB, TARGET, &capsule, &signer)
            .unwrap();
        assert!(ReadMethodAnalysisReceipt::verify_for_job(&bytes, &key, &expected(), 149).is_err());
        let foreign = PurposeSigner::from_secret_bytes(PURPOSE, [2; 32])
            .unwrap()
            .verifier()
            .sec1_bytes();
        assert!(
            ReadMethodAnalysisReceipt::verify_for_job(&bytes, &foreign, &expected(), 150).is_err()
        );
        let mut aliased = vec![b' '];
        aliased.extend(&bytes);
        assert!(
            ReadMethodAnalysisReceipt::verify_for_job(&aliased, &key, &expected(), 150).is_err()
        );
        let legacy =
            PurposeSigner::from_secret_bytes(super::super::receipt::PURPOSE, [1; 32]).unwrap();
        assert!(
            observed()
                .into_receipt(JOB, TARGET, &capsule, &legacy)
                .is_err()
        );
        let mut object: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        object["claims"]["transactionHash"] = serde_json::json!(vec![0_u8; 32]);
        assert!(
            ReadMethodAnalysisReceipt::verify_for_job(
                &canonical_bytes(&object).unwrap(),
                &key,
                &expected(),
                150
            )
            .is_err()
        );
    }

    #[test]
    fn read_and_signed_receipts_cannot_substitute_for_either_authoritative_job_kind() {
        let capsule = Digest::of(b"capsule");
        let read_signer = PurposeSigner::from_secret_bytes(PURPOSE, [1; 32]).unwrap();
        let signed_signer =
            PurposeSigner::from_secret_bytes(super::super::receipt::PURPOSE, [1; 32]).unwrap();
        let key = read_signer.verifier().sec1_bytes();
        let read_bytes = observed()
            .into_receipt(JOB, TARGET, &capsule, &read_signer)
            .unwrap();
        let signed_bytes = super::super::ObservedMethodAnalysis {
            transaction_hash: [9; 32],
            observed_at_ms: 150,
            document: observed().document,
        }
        .into_receipt(JOB, TARGET, &capsule, &signed_signer)
        .unwrap();
        let read_job = AnalysisJobBindings::Read(expected());
        let signed_job =
            AnalysisJobBindings::Signed(super::super::receipt::AnalysisJobExpectation {
                analysis_id: JOB.into(),
                target_runtime_id: TARGET.into(),
                capsule_digest: capsule,
                transaction_hash: [9; 32],
                participant_id: JOB.into(),
                privacy_domain_id: TARGET.into(),
                workload_id: format!("urn:openpc:workload:{JOB}"),
                root_runtime_binding_id: TARGET.into(),
                root_contract_method_policy_id: JOB.into(),
                policy_generation_digest: Digest::of(b"policy"),
                created_at_ms: 100,
                expires_at_ms: 200,
            });
        assert!(matches!(
            read_job.verify_for_job(&read_bytes, &key, 150).unwrap(),
            VerifiedAnalysisReceipt::Read(_)
        ));
        assert!(matches!(
            signed_job.verify_for_job(&signed_bytes, &key, 150).unwrap(),
            VerifiedAnalysisReceipt::Signed(_)
        ));
        assert!(read_job.verify_for_job(&signed_bytes, &key, 150).is_err());
        assert!(signed_job.verify_for_job(&read_bytes, &key, 150).is_err());
    }

    #[test]
    fn authoritative_job_decoder_rejects_mixed_unknown_and_duplicate_bindings() {
        let job = serde_json::json!({
            "executionKind": "ETH_CALL",
            "executionContextVersion": "1.0",
            "analysisId": JOB,
            "targetRuntimeId": TARGET,
            "capsuleDigest": Digest::of(b"capsule"),
            "callIntentDigest": Digest::of(b"call intent"),
            "participantId": JOB,
            "privacyDomainId": TARGET,
            "workloadId": format!("urn:openpc:workload:{JOB}"),
            "rootRuntimeBindingId": TARGET,
            "rootContractMethodPolicyId": JOB,
            "policyGenerationDigest": Digest::of(b"policy"),
            "createdAtMs": 100,
            "expiresAtMs": 200
        });
        assert!(matches!(
            serde_json::from_value::<AnalysisJobBindings>(job.clone()).unwrap(),
            AnalysisJobBindings::Read(_)
        ));
        for (field, value) in [
            ("transactionHash", serde_json::json!(vec![9; 32])),
            ("executionKind", serde_json::json!("RAW_SUBMISSION")),
            ("ready", serde_json::json!(true)),
        ] {
            let mut changed = job.clone();
            changed[field] = value;
            assert!(serde_json::from_value::<AnalysisJobBindings>(changed).is_err());
        }
        let bytes = serde_json::to_string(&job).unwrap();
        let duplicate = format!("{{\"analysisId\":\"{JOB}\",{}", &bytes[1..]);
        assert!(serde_json::from_str::<AnalysisJobBindings>(&duplicate).is_err());
    }
}
