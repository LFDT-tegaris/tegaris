//! Same-policy serving handover after a governed credential successor.
//! Bootstrap/history adoption never grants serving. Each new admission commits
//! before its single-use first signature; unsigned uncertainty remains closed.
use super::*;
use crate::runtime_target::TargetDispositionBootstrap;
use pc_runtime_types::target_disposition::TargetDispositionAction;
use serde_json::{Value, json};

/// Original in-process authority only. Never serializable or reconstructed from
/// an unsigned admission. Confirmed pre-signing contention preserves this value.
const CREDENTIAL_SUPERSEDED: &str = "credential serving admission superseded";

pub struct CredentialServingContinuation {
    phase: CredentialServingPhase,
}
enum CredentialServingPhase {
    Admitted {
        permit: issuance::FirstIssuePermit,
    },
    Signed {
        claims: TargetDispositionDelivery,
        wire: Vec<u8>,
    },
}
impl CredentialServingContinuation {
    fn claims(&self) -> &TargetDispositionDelivery {
        match &self.phase {
            CredentialServingPhase::Admitted { permit } => permit.claims(),
            CredentialServingPhase::Signed { claims, .. } => claims,
        }
    }
}

impl TargetDispositionStore {
    /// Native worker only. The source is pinned by the Fleet-signed bootstrap;
    /// SQL independently derives the committed credential-transition identity.
    pub async fn reconcile_credential_serving(
        &self,
        peer: &crate::TargetIdentity,
        bootstrap: &TargetDispositionBootstrap,
        pending: &mut Option<CredentialServingContinuation>,
    ) -> Result<bool> {
        if pending.is_some() {
            return self
                .issue_credential_admission(peer, bootstrap, pending)
                .await;
        }
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        if self.bootstrap_identity(&mut tx, peer).await? != bootstrap.target {
            return Err(rejected());
        }
        let row = sqlx::query("select a.binding,a.admission_digest,d.signed_delivery,k.signed_acknowledgement from control.runtime_target_disposition_admission a left join control.runtime_target_disposition_delivery d using(participant_id,privacy_domain_id,runtime_target_id,revision) left join control.runtime_target_disposition_acknowledgement k using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest) where a.participant_id=openpc.current_participant_id() and a.privacy_domain_id=openpc.current_privacy_domain_id() and a.runtime_target_id=$1::text::uuid order by a.revision desc limit 1")
            .bind(&peer.target_id).fetch_one(&mut *tx).await.map_err(database_error)?;
        let mut binding: Value = row.try_get("binding").map_err(|_| unavailable())?;
        let digest: String = row.try_get("admission_digest").map_err(|_| unavailable())?;
        binding["committed_admission_digest"] = json!(stored_credential_digest(&digest)?);
        let claims: TargetDispositionDelivery =
            serde_json::from_value(binding).map_err(|_| unavailable())?;
        claims.validate().map_err(|_| unavailable())?;
        if claims.source != bootstrap.source {
            return Err(rejected());
        }
        let wire: Option<Vec<u8>> = row.try_get("signed_delivery").map_err(|_| unavailable())?;
        let ack: Option<Vec<u8>> = row
            .try_get("signed_acknowledgement")
            .map_err(|_| unavailable())?;
        tx.rollback().await.map_err(database_error)?;
        if wire.is_none() {
            return self
                .recover_credential_delivery(peer, bootstrap, &claims, &digest, pending)
                .await;
        }
        let key = self
            .target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let verifier = TargetDispositionVerifier::from_host_keys(
            claims.target.clone(),
            &self.control_signer.verifier().sec1_bytes(),
            &key,
        )
        .map_err(|_| unavailable())?;
        let delivery = verifier
            .verify_delivery(
                wire.as_deref()
                    .ok_or("credential serving admission has no durable delivery")?,
                &bootstrap.source,
            )
            .map_err(|_| rejected())?;
        if delivery.claims() != &claims {
            return Err(rejected());
        }
        if claims.target != bootstrap.target {
            if bootstrap.credential_predecessor.as_ref() != Some(&claims.target)
                || !matches!(
                    claims.action,
                    TargetDispositionAction::ConfirmActivation | TargetDispositionAction::Restore
                )
            {
                return Ok(false);
            }
            verifier
                .verify_acknowledgement(ack.as_deref().ok_or_else(unavailable)?, &delivery)
                .map_err(|_| rejected())?;
            let mut tx = self.pool.begin().await.map_err(database_error)?;
            self.context(&mut tx).await?;
            let row=sqlx::query("select binding,admission_digest from openpc.begin_runtime_target_credential_withdrawal($1::text::uuid,$2,$3)")
                .bind(&peer.target_id).bind(format!("sha256:{}",peer.certificate_fingerprint.as_str()))
                .bind(i64::try_from(claims.revision).map_err(|_| unavailable())?)
                .fetch_one(&mut *tx).await.map_err(database_error)?;
            let next = credential_claims(&row, None)?;
            if !next.is_workload_credential_withdrawal()
                || next.target != bootstrap.target
                || next.source != bootstrap.source
            {
                return Err(rejected());
            }
            // Compare the new semantic predecessor before consuming the permit;
            // signature creation remains strictly after the admission commits.
            if next.previous_revision != claims.revision
                || next.previous_delivery_digest.as_ref() != Some(delivery.signed_digest())
            {
                return Err(rejected());
            }
            let permit = issuance::FirstIssuePermit::commit_new(tx, None, next).await?;
            *pending = Some(CredentialServingContinuation {
                phase: CredentialServingPhase::Admitted { permit },
            });
            return self
                .issue_credential_admission(peer, bootstrap, pending)
                .await;
        }
        let Some(ack) = ack else { return Ok(false) };
        verifier
            .verify_acknowledgement(&ack, &delivery)
            .map_err(|_| rejected())?;
        let ours = matches!(&claims.cause, pc_runtime_types::target_disposition::TargetDispositionCause::Dependency {
            owner:pc_runtime_types::target_disposition::TargetDispositionDependency::Workload,resource_id,revision,..}
            if resource_id==&bootstrap.target.credential_id && *revision==bootstrap.target.credential_epoch);
        if !ours {
            return Ok(matches!(
                claims.action,
                TargetDispositionAction::ConfirmActivation | TargetDispositionAction::Restore
            ));
        }
        if claims.action == TargetDispositionAction::Restore {
            return Ok(true);
        }
        if !claims.is_workload_credential_withdrawal() {
            return Err(rejected());
        }
        let prepared = self.prepare_installed_current_data(peer).await?;
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        let mut held = prepared
            .retain(self, &mut tx, &json!({"source":bootstrap.source}))
            .await?;
        let mut proof = held.proof().clone();
        bind_credential_proof(&mut proof, bootstrap, &claims, &digest);
        let (wire, nonce, mac) = self.credential_proof_wire("RESTORE", &proof)?;
        let row=sqlx::query("select binding,admission_digest from openpc.begin_runtime_target_credential_restore($1,$2,$3)")
            .bind(wire).bind(nonce).bind(mac).fetch_one(&mut *tx).await.map_err(database_error)?;
        let next = credential_claims(&row, Some(&proof))?;
        if next.target != bootstrap.target
            || next.source != bootstrap.source
            || next.cause != claims.cause
            || next.action != TargetDispositionAction::Restore
        {
            return Err(rejected());
        }
        held.revalidate().await?;
        let permit = issuance::FirstIssuePermit::commit_current_data(tx, held, next).await?;
        *pending = Some(CredentialServingContinuation {
            phase: CredentialServingPhase::Admitted { permit },
        });
        self.issue_credential_admission(peer, bootstrap, pending)
            .await
    }

    async fn recover_credential_delivery(
        &self,
        peer: &crate::TargetIdentity,
        bootstrap: &TargetDispositionBootstrap,
        head: &TargetDispositionDelivery,
        head_digest: &str,
        pending: &mut Option<CredentialServingContinuation>,
    ) -> Result<bool> {
        // Authenticate the actual last delivered/acknowledged native state.
        // A missing delivery is never evidence of an unused signer permission.
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        let row = sqlx::query("select a.binding,a.admission_digest,d.signed_delivery,k.signed_acknowledgement from control.runtime_target_disposition_admission a join control.runtime_target_disposition_delivery d using(participant_id,privacy_domain_id,runtime_target_id,revision) join control.runtime_target_disposition_acknowledgement k using(participant_id,privacy_domain_id,runtime_target_id,delivery_digest) where a.participant_id=openpc.current_participant_id() and a.privacy_domain_id=openpc.current_privacy_domain_id() and a.runtime_target_id=$1::text::uuid order by a.revision desc limit 1")
            .bind(&peer.target_id).fetch_one(&mut *tx).await.map_err(database_error)?;
        let mut binding: Value = row.try_get("binding").map_err(database_error)?;
        let anchor_digest: String = row.try_get("admission_digest").map_err(database_error)?;
        binding["committed_admission_digest"] = json!(stored_credential_digest(&anchor_digest)?);
        let anchor: TargetDispositionDelivery =
            serde_json::from_value(binding).map_err(|_| rejected())?;
        let key = self
            .target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let verifier = TargetDispositionVerifier::from_host_keys(
            anchor.target.clone(),
            &self.control_signer.verifier().sec1_bytes(),
            &key,
        )
        .map_err(|_| rejected())?;
        let wire: Vec<u8> = row.try_get("signed_delivery").map_err(database_error)?;
        let delivery = verifier
            .verify_delivery(&wire, &bootstrap.source)
            .map_err(|_| rejected())?;
        let ack: Vec<u8> = row
            .try_get("signed_acknowledgement")
            .map_err(database_error)?;
        verifier
            .verify_acknowledgement(&ack, &delivery)
            .map_err(|_| rejected())?;
        if delivery.claims() != &anchor
            || head.target != bootstrap.target
            || head.source != bootstrap.source
        {
            return Err(rejected());
        }
        let row = sqlx::query("select binding,admission_digest from openpc.begin_runtime_target_credential_recovery($1::text::uuid,$2,$3,$4)")
            .bind(&peer.target_id).bind(format!("sha256:{}",peer.certificate_fingerprint.as_str()))
            .bind(i64::try_from(head.revision).map_err(|_| rejected())?).bind(head_digest)
            .fetch_one(&mut *tx).await.map_err(database_error)?;
        let next = credential_claims(&row, None)?;
        if !next.is_workload_credential_withdrawal()
            || next.target != bootstrap.target
            || next.source != bootstrap.source
            || next.previous_revision != anchor.revision
            || next.previous_delivery_digest.as_ref() != Some(delivery.signed_digest())
        {
            return Err(rejected());
        }
        let permit = issuance::FirstIssuePermit::commit_new(tx, None, next).await?;
        *pending = Some(CredentialServingContinuation {
            phase: CredentialServingPhase::Admitted { permit },
        });
        self.issue_credential_admission(peer, bootstrap, pending)
            .await
    }

    fn credential_proof_wire(
        &self,
        domain: &str,
        proof: &Value,
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        if !matches!(domain, "RESTORE" | "ISSUANCE") {
            return Err(rejected());
        }
        let wire = canonical_bytes(proof).map_err(|_| unavailable())?;
        if wire.len() > 16384 {
            return Err(rejected());
        }
        let mut nonce = Vec::with_capacity(32);
        nonce.extend_from_slice(uuid::Uuid::now_v7().as_bytes());
        nonce.extend_from_slice(uuid::Uuid::now_v7().as_bytes());
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.commit_key)
            .map_err(|_| unavailable())?;
        mac.update(format!("OPENPC_TARGET_CREDENTIAL_{domain}_V1").as_bytes());
        mac.update(&Sha256::digest(&wire));
        mac.update(&nonce);
        Ok((wire, nonce, mac.finalize().into_bytes().to_vec()))
    }

    async fn issue_credential_admission(
        &self,
        peer: &crate::TargetIdentity,
        bootstrap: &TargetDispositionBootstrap,
        pending: &mut Option<CredentialServingContinuation>,
    ) -> Result<bool> {
        let claims = pending.as_ref().ok_or_else(unavailable)?.claims().clone();
        if claims.target != bootstrap.target || claims.source != bootstrap.source {
            *pending = None;
            return Err(rejected());
        }
        let mut check = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut check).await?;
        let current = self
            .check_credential_issuance_head(&mut check, peer, &claims)
            .await;
        check.rollback().await.map_err(database_error)?;
        if let Err(error) = current {
            if error == CREDENTIAL_SUPERSEDED {
                *pending = None;
            }
            withdrawal_stage_failure("credential_head", &claims, &error);
            return Err(error);
        }
        // One preparation per worker tick. Failed validation never enters the
        // signer. Every later attempt reacquires all authority and source fences;
        // no timeout or uncertain commit is reclassified as BUSY.
        let (mut tx, held) = match self
            .prepare_credential_issuance(peer, bootstrap, &claims)
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                withdrawal_stage_failure("credential_preparation", &claims, &error);
                return Err(error);
            }
        };
        // Consume only on the real signer boundary. Persistence failures retain
        // these exact bytes; a later tick must never call the signer again.
        if matches!(
            pending.as_ref().map(|p| &p.phase),
            Some(CredentialServingPhase::Admitted { .. })
        ) {
            let Some(CredentialServingContinuation {
                phase: CredentialServingPhase::Admitted { permit },
            }) = pending.take()
            else {
                return Err(unavailable());
            };
            let wire = permit.sign(&self.control_signer).inspect_err(|error| {
                withdrawal_stage_failure("credential_signer", &claims, error)
            })?;
            *pending = Some(CredentialServingContinuation {
                phase: CredentialServingPhase::Signed {
                    claims: claims.clone(),
                    wire,
                },
            });
        }
        let Some(CredentialServingPhase::Signed { wire, .. }) = pending.as_ref().map(|p| &p.phase)
        else {
            return Err(unavailable());
        };
        self.commit_in_transaction(&mut tx, "DELIVERY", wire)
            .await
            .inspect_err(|error| withdrawal_stage_failure("credential_delivery", &claims, error))?;
        tx.commit().await.map_err(|error| {
            let error = withdrawal_database_error("credential_delivery_commit", error);
            withdrawal_stage_failure("credential_delivery_commit", &claims, &error);
            error
        })?;
        *pending = None;
        if let Some(held) = held {
            held.release().await?;
        }
        Ok(false)
    }

    async fn check_credential_issuance_head(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        peer: &crate::TargetIdentity,
        claims: &TargetDispositionDelivery,
    ) -> Result<()> {
        let binding: Value = sqlx::query_scalar(
            "select openpc.lock_runtime_target_credential_head($1::text::uuid,$2,$3)",
        )
        .bind(&peer.target_id)
        .bind(i64::try_from(claims.revision).map_err(|_| unavailable())?)
        .bind(&format!(
            "sha256:{}",
            claims.committed_admission_digest.as_str()
        ))
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| {
            if matches!(&error, sqlx::Error::Database(db)
                if db.code().as_deref() == Some("P0001") && db.message() == "TARGET-DISPOSITION-CREDENTIAL-HEAD")
            {
                CREDENTIAL_SUPERSEDED.into()
            } else {
                withdrawal_database_error("credential_head_lock", error)
            }
        })?;
        let mut expected = serde_json::to_value(claims).map_err(|_| unavailable())?;
        expected
            .as_object_mut()
            .ok_or_else(unavailable)?
            .remove("committed_admission_digest");
        if binding != expected || claims.target != self.bootstrap_identity(tx, peer).await? {
            return Err(rejected());
        }
        Ok(())
    }

    async fn prepare_credential_issuance(
        &self,
        peer: &crate::TargetIdentity,
        bootstrap: &TargetDispositionBootstrap,
        claims: &TargetDispositionDelivery,
    ) -> Result<(
        Transaction<'static, Postgres>,
        Option<super::current_data::RetainedCurrentData>,
    )> {
        let prepared = if claims.action == TargetDispositionAction::Restore {
            Some(self.prepare_installed_current_data(peer).await?)
        } else {
            None
        };
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        let result = async {
            self.context(&mut tx).await?;
            let mut held = match &prepared {
                Some(prepared) => Some(
                    prepared
                        .retain(self, &mut tx, &json!({"source":bootstrap.source}))
                        .await?,
                ),
                None => None,
            };
            let digest = format!("sha256:{}", claims.committed_admission_digest.as_str());
            if let Some(held) = &held {
                let mut proof = held.proof().clone();
                bind_credential_proof(&mut proof, bootstrap, claims, &digest);
                let (wire, nonce, mac) = self.credential_proof_wire("ISSUANCE", &proof)?;
                sqlx::query(
                    "select openpc.check_runtime_target_credential_proof('ISSUANCE',$1,$2,$3)",
                )
                .bind(wire)
                .bind(nonce)
                .bind(mac)
                .execute(&mut *tx)
                .await
                .map_err(database_error)?;
            }
            self.check_credential_issuance_head(&mut tx, peer, claims)
                .await?;
            self.record_issuance_source(&mut tx, claims).await?;
            if let Some(held) = &mut held {
                held.revalidate().await?;
            }
            Ok(held)
        }
        .await;
        match result {
            Ok(held) => Ok((tx, held)),
            Err(error) => {
                tx.rollback().await.map_err(|_| unavailable())?;
                Err(error)
            }
        }
    }
}

fn stored_credential_digest(value: &str) -> Result<Digest> {
    Digest::parse(value.strip_prefix("sha256:").ok_or_else(unavailable)?).map_err(|_| unavailable())
}
fn credential_claims(
    row: &sqlx::postgres::PgRow,
    proof: Option<&Value>,
) -> Result<TargetDispositionDelivery> {
    let mut binding: Value = row.try_get("binding").map_err(|_| unavailable())?;
    let digest = stored_credential_digest(
        &row.try_get::<String, _>("admission_digest")
            .map_err(|_| unavailable())?,
    )?;
    let committed = match proof {
        Some(proof) => json!({"binding":binding,"restorationProof":proof}),
        None => binding.clone(),
    };
    if Digest::of(canonical_bytes(&committed).map_err(|_| unavailable())?) != digest {
        return Err(rejected());
    }
    binding["committed_admission_digest"] = json!(digest);
    let claims: TargetDispositionDelivery =
        serde_json::from_value(binding).map_err(|_| unavailable())?;
    claims.validate().map_err(|_| rejected())?;
    Ok(claims)
}
fn bind_credential_proof(
    proof: &mut Value,
    bootstrap: &TargetDispositionBootstrap,
    head: &TargetDispositionDelivery,
    digest: &str,
) {
    proof["target"] = json!(bootstrap.target);
    proof["dispositionRevision"] = json!(head.revision);
    proof["admissionDigest"] = json!(digest);
}
