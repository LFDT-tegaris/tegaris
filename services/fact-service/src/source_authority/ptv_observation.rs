//! Data-only acquisition of independent chain evidence. No Control transaction,
//! workload authorization capability or registry guard survives into this phase.
use super::ptv_admission::PtvSourcePin;
use super::*;
use openpc_multi_rpc::{
    journal::VerifiedPtvJournalCandidate,
    ptv_observation::{PtvObservationKind, PtvTransactionQuery, observe_ptv_transaction},
};
use pc_facts_core::{FactChainAnchor, FactObject, FactSubject};
use std::path::Path;
use tokio::time::Instant;

pub(crate) struct PreparedPtvObservation {
    pub(super) candidate: VerifiedPtvJournalCandidate,
    pub(super) retained: Option<(String, String)>,
    pub(super) pin: PtvSourcePin,
    pub(super) expires_at_ms: u64,
    pub(super) valid_until_ns: u64,
    pub(super) operation_deadline: Instant,
    pub(super) observation_deadline: Instant,
}
impl PreparedPtvObservation {
    pub(crate) fn operation_deadline(&self) -> Instant {
        self.operation_deadline
    }
    pub(super) fn assert_fresh(&self) -> Result<()> {
        if Instant::now() >= self.operation_deadline
            || now_ns()? >= self.valid_until_ns
            || (self.retained.is_none()
                && self
                    .candidate
                    .first_use_valid_until_ms()
                    .is_some_and(|until| now_ns().map_or(true, |now| now / 1_000_000 >= until)))
        {
            return Err(SourceAuthorityError::Expired);
        }
        Ok(())
    }
    // Every plan in prepare_retained has the same immutable source pin.
    // Installing a new connection per concurrent plan invalidates its siblings.
    pub(crate) async fn snapshots(
        &self,
        providers: &openpc_multi_rpc::provider_connection::ConnectionRegistry,
        directory: &Path,
    ) -> Result<Vec<openpc_multi_rpc::provider_connection::HttpConnectionSnapshot>> {
        self.assert_fresh()?;
        let deadline = self.observation_deadline;
        let mut snapshots = Vec::with_capacity(self.pin.providers.len());
        for provider in &self.pin.providers {
            let scope = (
                Uuid::parse_str(&self.pin.scope.participant_id)
                    .map_err(|_| SourceAuthorityError::Binding)?,
                Uuid::parse_str(&self.pin.scope.privacy_domain_id)
                    .map_err(|_| SourceAuthorityError::Binding)?,
            );
            let snapshot = super::provider::prepare_provider(
                provider, scope, directory, providers, deadline, true, None,
            )
            .await?;
            snapshots.push(snapshot);
        }
        Ok(snapshots)
    }
    pub(crate) async fn observe(
        self,
        snapshots: &[openpc_multi_rpc::provider_connection::HttpConnectionSnapshot],
    ) -> Result<ObservedPtvAdmission> {
        self.assert_fresh()?;
        let candidate = &self.candidate;
        let retained = &self.retained;
        let projection = candidate.projection();
        let admission = &projection.admission;
        let ptv = admission
            .ptv
            .as_ref()
            .ok_or(SourceAuthorityError::Binding)?;

        let mined = projection
            .mined_anchor
            .as_ref()
            .ok_or(SourceAuthorityError::Binding)?;
        let chain = admission
            .chain
            .as_ref()
            .ok_or(SourceAuthorityError::Binding)?;
        let rule = self.pin.profile.finality.clone();
        let count = rule.confirmations;
        if admission.owner.participant_id != self.pin.scope.participant_id
            || admission.owner.privacy_domain_id != self.pin.scope.privacy_domain_id
            || admission.target_runtime_id != self.pin.scope.runtime_target_id
            || projection.transaction.chain_id != self.pin.scope.chain_id
            || format!("0x{}", chain.genesis_digest.as_str()) != self.pin.scope.genesis_hash
            || self.pin.providers.len() < usize::from(rule.required_observations)
        {
            return Err(SourceAuthorityError::Binding);
        }
        let query = PtvTransactionQuery {
            chain_id: self.pin.scope.chain_id,
            genesis_hash: chain.genesis_digest.clone(),
            transaction_hash: projection.transaction.transaction_hash,
            sender: projection.transaction.sender_address,
            nonce: projection.transaction.nonce,
            destination: admission
                .contract_address
                .ok_or(SourceAuthorityError::Binding)?,
            block_number: mined.block_number,
            block_hash: mined.block_hash.clone(),
            transaction_index: mined.transaction_index,
            confirmations: count,
        };
        let mut evidence = Vec::new();
        let mut identities = std::collections::BTreeSet::new();
        let mut observed = u64::MAX;
        // An already admitted immutable source is historical provenance. Its
        // original authentication expiry is preserved, not extended or reused
        // as a current capability. A new Fact requires current source/workload
        // authority and independent chain evidence below.
        let expires = self.expires_at_ms;
        let first_use_valid_until_ms = retained
            .is_none()
            .then(|| candidate.first_use_valid_until_ms())
            .flatten();
        let deadline = self.observation_deadline;
        for index in 0..self.pin.providers.len() {
            let provider = &self.pin.providers[index];
            if !identities.insert(provider.provider_id.clone()) {
                return Err(SourceAuthorityError::Binding);
            }
            let profile = openpc_multi_rpc::qualify_provider_profile(
                &provider.profile_cbor,
                &format!("sha256:{}", provider.artifact_digest.as_str()),
            )
            .map_err(|_| SourceAuthorityError::Binding)?;
            for method in ["eth_getTransactionByHash", "eth_getTransactionReceipt"] {
                if !profile
                    .method_data_classes
                    .iter()
                    .any(|entry| entry.method == method)
                {
                    return Err(SourceAuthorityError::Binding);
                }
            }
            let snapshot = snapshots.get(index).ok_or(SourceAuthorityError::Binding)?;
            let connection = snapshot
                .capture_lease()
                .map_err(|_| SourceAuthorityError::Binding)?;
            let revalidate = || {
                self.assert_fresh()
                    .map_err(|_| pc_runtime_types::RuntimeError::GenerationMismatch)?;
                snapshot
                    .require_current()
                    .map_err(|_| pc_runtime_types::RuntimeError::GenerationMismatch)
            };
            let kind = match retained {
                Some((digest, _)) => PtvObservationKind::Retained {
                    signed_predecessor: digest,
                },
                None => PtvObservationKind::Admission,
            };
            let observation =
                observe_ptv_transaction(&connection, &query, kind, deadline, &revalidate)
                    .await
                    .inspect_err(|error| {
                        eprintln!(
                            "{}",
                            serde_json::json!({
                    "event":"ptv_chain_observation_failed","candidateId":candidate.candidate_id(),
                    "providerIndex":index,"category":format!("{error:?}"),"code":error.pc_code()})
                        )
                    })
                    .map_err(|_| SourceAuthorityError::Binding)?;
            observation
                .validate(
                    &query,
                    connection
                        .record()
                        .map_err(|_| SourceAuthorityError::Binding)?,
                    now_ns()? / 1_000_000,
                )
                .map_err(|_| SourceAuthorityError::Binding)?;
            match (retained, observation.admission_payload()) {
                (None, Some((transaction, success))) if transaction.destination() == Some(&ptv.contract_source.contract_address)
                    && transaction.data().get(..4) == Some(ptv.contract_source.selector.as_slice())
                    && *success == (mined.execution == openpc_multi_rpc::submission_status::ExecutionOutcome::Success) => {}
                (Some(_), None) => {}
                _ => return Err(SourceAuthorityError::Binding),
            }
            observed = observed.min(observation.completed_at_ms());
            // The observation owner enforced its live transport deadline.
            // Its DNS/connection lease is not the admitted fact freshness rule.
            evidence.push(serde_json::json!({"providerProfileDigest":provider.artifact_digest,"observationDigest":observation.digest(),
                "headNumber":observation.head_number().to_string(),"headHash":observation.head_hash()}));
        }
        let completed = now_ns()? / 1_000_000;
        if expires <= observed
            || completed >= expires
            || first_use_valid_until_ms.is_some_and(|until| completed >= until)
        {
            return Err(SourceAuthorityError::Expired);
        }
        let subject = FactSubject::TransactionVisibility {
            runtime_binding_id: admission.runtime_binding_id.clone(),
            runtime_binding_revision: ptv.runtime_binding_revision,
            contract_method_policy_id: ptv.contract_method_policy_id.clone(),
            contract_method_policy_revision: ptv.contract_method_policy_revision,
            transaction_hash: format!(
                "0x{}",
                projection
                    .transaction
                    .transaction_hash
                    .iter()
                    .map(|v| format!("{v:02x}"))
                    .collect::<String>()
            ),
        };
        let object = FactObject::TransactionViewers {
            sender: ptv.sender.clone(),
            viewers: ptv.normalized_viewers.clone(),
            normalized_viewer_digest: format!("sha256:{}", ptv.normalized_viewer_digest.as_str()),
            admission_digest: format!("sha256:{}", projection.intent.admission_digest.as_str()),
        };
        let anchor = FactChainAnchor {
            chain_id: self.pin.scope.chain_id.to_string(),
            genesis_hash: self.pin.scope.genesis_hash.clone(),
            network_id: chain.network_id.clone(),
            block_height: mined.block_number,
            block_hash: format!("0x{}", mined.block_hash.as_str()),
            finality_rule_id: rule.rule_id.clone(),
            transaction_index: Some(mined.transaction_index),
            log_index: None,
        };
        let finality_anchor = pc_facts_core::sha256(
            &crate::state_value::canonical(&anchor).map_err(|_| SourceAuthorityError::Binding)?,
        );
        let payload=crate::state_value::canonical(&serde_json::json!({"purpose":"openpc:ptv-transaction-viewers:v2",
            "scope":self.pin.scope,"subject":subject,"object":object,"chainAnchor":anchor,"signedTransaction":projection.transaction,
            "successfulExecution":mined.execution==openpc_multi_rpc::submission_status::ExecutionOutcome::Success}))
            .map_err(|_|SourceAuthorityError::Binding)?;
        let provenance=crate::state_value::canonical(&serde_json::json!({
            "purpose":"openpc:ptv-admission-provenance:v2","sourceProfileDigest":self.pin.source_digest,
            "sourcePayloadDigest":Digest::of(candidate.original_cose()),"configurationDigest":self.pin.configuration_digest,
            "originalCandidateCoseDigest":Digest::of(candidate.original_cose()),"sourceJournalSequence":projection.sequence.to_string(),
            "sourceCommandId":projection.intent.command_id,"originalAdmissionDigest":projection.intent.admission_digest,
            "contractSourceDigest":ptv.contract_source_digest,"recipientPolicyDigest":ptv.recipient_policy_digest,
            "normalizedViewerDigest":ptv.normalized_viewer_digest,"finalityAnchor":finality_anchor.iter().map(|v|format!("{v:02x}")).collect::<String>(),
            "providerObservations":evidence,"configurationSourceDigest":self.pin.configuration_source_digest,
            "factAdmissionProfile":self.pin.profile,"factAdmissionProfileDigest":Digest::of(self.pin.profile.to_cbor().map_err(|_|SourceAuthorityError::Binding)?),
            "ptvPredecessorFactDigest":retained.as_ref().map(|value|&value.0),
        })).map_err(|_|SourceAuthorityError::Binding)?;
        self.assert_fresh()?;
        let fact_candidate_id = retained.as_ref().map_or_else(
            || candidate.candidate_id().to_owned(),
            |value| value.1.clone(),
        );
        Ok(ObservedPtvAdmission {
            source_pin: self.pin,
            predecessor_digest: retained.as_ref().map(|value| value.0.clone()),
            operation_deadline: self.operation_deadline,
            valid_until_ns: self.valid_until_ns,
            fact_candidate_id,
            candidate: self.candidate,
            subject,
            object,
            anchor,
            payload,
            provenance,
            observed_at_ms: observed,
            expires_at_ms: expires,
            first_use_valid_until_ms,
            finality_anchor,
        })
    }
}
