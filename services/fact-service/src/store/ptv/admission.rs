use super::*;
use crate::source_authority::ObservedPtvAdmission;
use pc_facts_core::{
    FactAdmissionCandidate, PTV_CANDIDATE_SCHEMA_ID, TrustedAdmissionContext, fact_schema_identity,
};
use uuid::Uuid;
impl FactStore {
    pub(crate) async fn admit_ptv(
        &self,
        source: &mut AuthorizedPtvPublication,
        mut observed: ObservedPtvAdmission,
        signer: &PurposeBoundFactSigner,
        artifacts: &std::path::Path,
        pin: &openpc_multi_rpc::journal::PtvCandidatePin,
    ) -> Result<DurableAdmissionOutcome, FactStoreError> {
        source.revalidate_observation(&mut observed).await?;
        let participant = &source.scope.participant_id;
        let privacy = &source.scope.privacy_domain_id;
        let candidate_id = observed.fact_candidate_id.as_str();
        let projection = observed.candidate.projection();
        let ptv = projection
            .admission
            .ptv
            .as_ref()
            .ok_or(FactStoreError::Lifecycle)?;
        let profile = &source.profile.profile_id;
        let mut tx = self.pool.begin().await?;
        set_context(&mut tx, participant, privacy).await?;
        writes::lock_scope(&mut tx, &source.scope).await?;
        if observed.predecessor_digest.is_none()
            && reconciliation::resolve(
                &mut tx,
                source,
                &observed.candidate,
                pin,
                &signer.verifier(),
            )
            .await?
            .is_some()
        {
            source
                .confirm_live()
                .await
                .map_err(|_| FactStoreError::Lifecycle)?;
            tx.commit().await?;
            return Ok(DurableAdmissionOutcome::IdempotentReplay);
        }
        let payload_digest = pc_facts_core::sha256(&observed.payload);
        if let Some(previous) = reads::replay(&mut tx, participant, privacy, candidate_id).await? {
            if previous != payload_digest {
                return Err(FactStoreError::ReplayDigestMismatch);
            }
            source
                .confirm_live()
                .await
                .map_err(|_| FactStoreError::Lifecycle)?;
            observed.assert_fresh()?;
            tx.commit().await?;
            return Ok(DurableAdmissionOutcome::IdempotentReplay);
        }
        if let Some(expected) = &observed.predecessor_digest {
            reads::require_refresh_predecessor(
                &mut tx,
                &source.scope,
                &observed.subject,
                expected,
                observed.candidate.original_cose(),
            )
            .await?;
        }
        let sequence = reads::next_sequence(&mut tx, participant, privacy, profile).await?;
        let now = reads::now_ms(&mut tx).await?;
        let schema =
            fact_schema_identity(PTV_CANDIDATE_SCHEMA_ID).ok_or(FactStoreError::Lifecycle)?;
        let candidate = FactAdmissionCandidate {
            candidate_id: candidate_id.into(),
            participant_id: participant.clone(),
            privacy_domain_id: privacy.clone(),
            source_profile_id: profile.clone(),
            generation_id: candidate_id.into(),
            schema_id: PTV_CANDIDATE_SCHEMA_ID,
            schema_version: pc_runtime_types::ptv_fact_schema::PTV_SCHEMA_VERSION.into(),
            schema_digest: *PTV_SCHEMA_DIGEST_V2,
            schema_purpose: schema.purpose_separator.into(),
            sequence,
            observed_at_ms: i64::try_from(observed.observed_at_ms)
                .map_err(|_| FactStoreError::Lifecycle)?,
            canonical_payload: observed.payload.clone(),
            declared_payload_digest: payload_digest,
            canonical_provenance: observed.provenance.clone(),
            declared_provenance_digest: pc_facts_core::sha256(&observed.provenance),
            finality_anchor: observed.finality_anchor,
            complete: true,
            semantic_valid: true,
            conflict_detected: false,
            terminal_denial: false,
        };
        let trusted = TrustedAdmissionContext {
            participant_id: participant.clone(),
            privacy_domain_id: privacy.clone(),
            source_profile_id: profile.clone(),
            generation_id: candidate_id.into(),
            expected_sequence: sequence,
            now_ms: i64::try_from(now).map_err(|_| FactStoreError::Lifecycle)?,
            maximum_age_ms: i64::try_from(observed.expires_at_ms - observed.observed_at_ms)
                .map_err(|_| FactStoreError::Lifecycle)?,
            independently_derived_provenance_digest: pc_facts_core::sha256(&observed.provenance),
            trusted_finality_anchor: observed.finality_anchor,
            profile_active: true,
            generation_fenced: false,
        };
        let validated = validate_admission(candidate, &trusted)?;
        let allocation = self
            .allocate_identity(
                &mut tx,
                &validated,
                &format!("urn:openpc:fact-profile:{profile}"),
            )
            .await?;
        let record = record::record(&observed, source, &validated, &allocation, signer)?;
        let checkpoint = pc_facts_core::sha256(observed.candidate.original_cose());
        let partition = Uuid::try_parse(candidate_id).map_err(|_| FactStoreError::Lifecycle)?;
        let batch = FactFeedBatch {
            participant_id: participant.clone(),
            privacy_domain_id: privacy.clone(),
            partition_id: partition,
            source_profile_id: profile.clone(),
            source_generation_id: candidate_id.into(),
            fact_generation_id: candidate_id.into(),
            checkpoint_id: partition,
            batch_sequence: 1,
            batch_digest: checkpoint,
            predecessor_batch_digest: None,
            range_start: observed.anchor.block_height,
            range_end: observed.anchor.block_height,
            record_count: 1,
            checkpoint_digest: checkpoint,
        };
        let event = FactFeedEvent {
            batch: batch.clone(),
            sequence: 1,
            event_id: partition,
            record_ordinal: 1,
            payload_cbor: crate::state_value::canonical(
                &serde_json::json!({"purpose":"openpc:ptv-source-journal-receipt:v1",
                "candidateId":candidate_id,"sourceJournalSequence":projection.sequence.to_string(),"sourceCandidateDigest":crate::signing::shard::digest_text(&checkpoint)}),
            )?,
            candidate_id: Some(candidate_id.into()),
        };
        let closing = FactFeedEvent {
            batch,
            sequence: 2,
            event_id: Uuid::now_v7(),
            record_ordinal: 2,
            payload_cbor: crate::state_value::canonical(
                &serde_json::json!({"purpose":"openpc:ptv-source-batch-closed:v1",
                "candidateId":candidate_id,"checkpointDigest":crate::signing::shard::digest_text(&checkpoint),"recordCount":"1"}),
            )?,
            candidate_id: None,
        };
        let occurrence = crate::state_value::canonical(
            &serde_json::json!({"purpose":"openpc:ptv-transaction-occurrence:v1",
            "scope":source.scope,"transactionHash":projection.transaction.transaction_hash}),
        )?;
        let occurrence = crate::state_value::SemanticOccurrence {
            digest: pc_facts_core::sha256(&occurrence),
            canonical: occurrence,
            value_digest: pc_facts_core::sha256(&crate::state_value::canonical(&observed.object)?),
        };
        let validated = validated.bind_complete_record(record)?;
        let signed = signer.sign_admission(&validated)?;
        signer.verifier().verify_fact(&validated, &signed)?;
        let source_sequence = i64::try_from(sequence).map_err(|_| FactStoreError::SequenceRace)?;
        let capability = self
            .capabilities
            .admit(&validated, &signed, source_sequence);
        let outcome =
            Self::insert_admission(&mut tx, &validated, &signed, source_sequence, &capability)
                .await?;
        if outcome != DurableAdmissionOutcome::AdmittedNotReady {
            return Err(FactStoreError::Lifecycle);
        }
        self.record_ptv_source_receipts(
            &mut tx,
            &validated,
            &event,
            &closing,
            &observed.provenance,
        )
        .await?;
        let material=serde_json::to_vec(&serde_json::json!({"participantId":participant,"privacyDomainId":privacy,
            "runtimeTargetId":source.scope.runtime_target_id,"chainId":source.scope.chain_id.to_string(),
            "transactionHash":format!("0x{}",projection.transaction.transaction_hash.iter().map(|v|format!("{v:02x}")).collect::<String>()),
            "runtimeBindingId":projection.admission.runtime_binding_id,"candidateId":candidate_id,
            "factDigest":crate::signing::shard::digest_text(validated.canonical_fact_digest()),
            "admissionDigest":format!("sha256:{}",projection.intent.admission_digest.as_str()),
            "normalizedViewerDigest":format!("sha256:{}",ptv.normalized_viewer_digest.as_str()),
            "sourceVerifiedAtMs":observed.candidate.verified_at_ms().to_string()})).map_err(|_|FactStoreError::Lifecycle)?;
        let capability = self
            .capabilities
            .ptv_transaction(&material, observed.candidate.original_cose());
        writes::bind_transaction(
            &mut tx,
            &material,
            observed.candidate.original_cose(),
            &capability,
        )
        .await?;
        let conflicting = self
            .record_occurrence(&mut tx, &validated, &occurrence)
            .await?;
        if !conflicting {
            self.publish_candidate_in_transaction(
                &mut tx,
                participant,
                privacy,
                candidate_id,
                signer,
                artifacts,
            )
            .await?;
        }
        self.record_admission_delivery(
            &mut tx,
            participant,
            privacy,
            candidate_id,
            &signer.verifier(),
        )
        .await?;
        source
            .confirm_live()
            .await
            .map_err(|_| FactStoreError::Lifecycle)?;
        observed.assert_fresh()?;
        tx.commit().await?;
        Ok(if conflicting {
            DurableAdmissionOutcome::Conflicting
        } else {
            outcome
        })
    }
}
