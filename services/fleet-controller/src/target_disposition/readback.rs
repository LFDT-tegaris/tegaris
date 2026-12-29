//! Recovery reads exact committed custody. These APIs never admit or sign.
use super::*;
use pc_runtime_types::target_disposition::TargetDispositionAction;

impl TargetDispositionStore {
    /// Lookup only, including after a process restart or uncertain publication.
    /// `Ok(false)` requires a verified original delivery awaiting its ACK. An
    /// absent, pending, withdrawn or unavailable head remains UNKNOWN/error.
    pub async fn lookup_fact_activation_confirmation(
        &self,
        original: OriginalTargetActivation<'_>,
        reader: &openpc_fact_service::PolicyFactReader,
        trust: TargetFactTrust<'_>,
    ) -> Result<bool> {
        self.lookup_fact_disposition(
            original,
            reader,
            trust,
            TargetDispositionAction::ConfirmActivation,
        )
        .await
    }

    /// Lookup of the original provably-unstarted restoration only. A Withdraw
    /// head is not authority to start a restoration from this recovery path.
    pub async fn lookup_fact_unstarted_restore(
        &self,
        original: OriginalTargetActivation<'_>,
        reader: &openpc_fact_service::PolicyFactReader,
        trust: TargetFactTrust<'_>,
    ) -> Result<bool> {
        // No current-serving read: a local suspension hint must be clearable
        // after the genuine ACK even when data has since expired. This lookup
        // creates neither an admission nor a currentness/serving capability.
        let _ = (reader, trust);
        self.lookup_unstarted_restore(original).await
    }

    pub async fn lookup_unstarted_restore(
        &self,
        original: OriginalTargetActivation<'_>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        sqlx::query("select openpc.assert_runtime_target_disposition_owner()")
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        let identity = self.bootstrap_identity(&mut tx, original.peer).await?;
        let locked: bool = sqlx::query_scalar("select pg_try_advisory_xact_lock_shared(hashtextextended('runtime-target-disposition:'||openpc.current_participant_id()::text||':'||openpc.current_privacy_domain_id()::text||':'||($1::text::uuid)::text,0))")
            .bind(&original.peer.target_id).fetch_one(&mut *tx).await.map_err(database_error)?;
        if !locked {
            return Err(TARGET_DISPOSITION_BUSY.into());
        }
        let row = sqlx::query("select a.binding,a.restoration_proof,a.admission_digest,d.signed_delivery,k.signed_acknowledgement from (select * from control.runtime_target_disposition_admission where participant_id=openpc.current_participant_id() and privacy_domain_id=openpc.current_privacy_domain_id() and runtime_target_id=$1::text::uuid order by revision desc limit 1) a join control.runtime_target_disposition_delivery d using(participant_id,privacy_domain_id,runtime_target_id,revision) left join control.runtime_target_disposition_acknowledgement k using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest)")
            .bind(&original.peer.target_id).fetch_one(&mut *tx).await.map_err(database_error)?;
        let binding: serde_json::Value = row.try_get("binding").map_err(|_| unavailable())?;
        let proof: serde_json::Value = row
            .try_get("restoration_proof")
            .map_err(|_| unavailable())?;
        let admission: String = row.try_get("admission_digest").map_err(|_| unavailable())?;
        let bytes: Vec<u8> = row.try_get("signed_delivery").map_err(|_| unavailable())?;
        let acknowledgement: Option<Vec<u8>> = row
            .try_get("signed_acknowledgement")
            .map_err(|_| unavailable())?;
        let digest = Digest::of(
            canonical_bytes(&serde_json::json!({"binding":binding,"restorationProof":proof}))
                .map_err(|_| unavailable())?,
        );
        if admission != format!("sha256:{}", digest.as_str()) {
            return Err(unavailable());
        }
        let mut claims = binding;
        claims.as_object_mut().ok_or_else(unavailable)?.insert(
            "committed_admission_digest".into(),
            serde_json::json!(digest),
        );
        let expected: TargetDispositionDelivery =
            serde_json::from_value(claims).map_err(|_| unavailable())?;
        if expected.action != TargetDispositionAction::Restore
            || expected.target != identity
            || !matches!(
                expected.cause,
                pc_runtime_types::target_disposition::TargetDispositionCause::Activation { .. }
            )
        {
            return Err(unavailable());
        }
        let target_key = self
            .target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&original.peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let verifier = TargetDispositionVerifier::from_host_keys(
            identity,
            &self.control_signer.verifier().sec1_bytes(),
            &target_key,
        )
        .map_err(|_| unavailable())?;
        let delivery = verifier
            .verify_delivery(&bytes, &expected.source)
            .map_err(|_| unavailable())?;
        if delivery.claims() != &expected {
            return Err(unavailable());
        }
        // Close the original transaction before the independent historical
        // crypto/observation lookup; no source locks or current leases are held.
        tx.commit().await.map_err(database_error)?;
        let custody = self
            .verify_restore_history(&original, &expected.source)
            .await?;
        if proof
            .get("capsuleDigest")
            .and_then(serde_json::Value::as_str)
            != Some(
                original
                    .capsule
                    .digest()
                    .map_err(|_| unavailable())?
                    .as_str(),
            )
            || proof
                .get("originalTokenDigest")
                .and_then(serde_json::Value::as_str)
                != Some(custody.token_digest.as_str())
            || proof
                .get("originalReceiptDigest")
                .and_then(serde_json::Value::as_str)
                != Some(custody.receipt_digest.as_str())
        {
            return Err(unavailable());
        }
        match acknowledgement {
            None => Ok(false),
            Some(bytes) => {
                verifier
                    .verify_acknowledgement(&bytes, &delivery)
                    .map_err(|_| unavailable())?;
                Ok(true)
            }
        }
    }

    async fn lookup_fact_disposition(
        &self,
        original: OriginalTargetActivation<'_>,
        reader: &openpc_fact_service::PolicyFactReader,
        trust: TargetFactTrust<'_>,
        action: TargetDispositionAction,
    ) -> Result<bool> {
        let current = self
            .current_for_installed_peer(original.peer)
            .await?
            .ok_or_else(unavailable)?;
        let bytes = current.signed_delivery.as_ref().ok_or_else(unavailable)?;
        let envelope: pc_runtime_types::SignedEnvelope<TargetDispositionDelivery> =
            serde_json::from_slice(bytes).map_err(|_| unavailable())?;
        if envelope.claims.action != action
            || envelope.claims.source.capsule_digest
                != original.capsule.digest().map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
        let target_key = self
            .target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&original.peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let verifier = TargetDispositionVerifier::from_host_keys(
            envelope.claims.target.clone(),
            &self.control_signer.verifier().sec1_bytes(),
            &target_key,
        )
        .map_err(|_| unavailable())?;
        let delivery = verifier
            .verify_delivery(bytes, &envelope.claims.source)
            .map_err(|_| unavailable())?;
        if delivery.claims().revision != current.revision
            || delivery.claims().committed_admission_digest != current.admission_digest
        {
            return Err(unavailable());
        }
        self.prepare_disposition_source(&original, DispositionSource::FactBound { reader, trust })
            .await?
            .revalidate_replay(self, &original, delivery.claims(), &current)
            .await?;
        match current.signed_acknowledgement {
            None => Ok(false),
            Some(bytes) => {
                verifier
                    .verify_acknowledgement(&bytes, &delivery)
                    .map_err(|_| unavailable())?;
                Ok(true)
            }
        }
    }
}
