//! Current authority plus exact retained delivery ancestry, never serving authority.
use super::*;
use crate::runtime_target::TargetDispositionBootstrap;

impl TargetDispositionStore {
    /// Authenticate one-hop succession before ADS can present the new peer.
    /// This deliberately does not require the discovery it enables or grant serving.
    pub async fn rebind_installed_transport(
        &self,
        fleet: &crate::FleetController,
        peer: &crate::TargetIdentity,
        original: &TargetDispositionBootstrap,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        let current = self.bootstrap_identity(&mut tx, peer).await?;
        if current != original.target {
            let predecessor: Option<serde_json::Value> = sqlx::query_scalar(
                "select openpc.runtime_discovery_credential_transition($1::text::uuid,$2,$3,$4)",
            )
            .bind(&peer.target_id)
            .bind(format!("sha256:{}", peer.certificate_fingerprint.as_str()))
            .bind(serde_json::to_value(&original.source).map_err(|_| rejected())?)
            .bind(serde_json::to_value(&original.target).map_err(|_| rejected())?)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_error)?;
            if predecessor
                .as_ref()
                .and_then(|value| value.get("predecessor"))
                != Some(&serde_json::to_value(&original.target).map_err(|_| rejected())?)
            {
                return Err(rejected());
            }
        }
        fleet
            .rebind_target_credential(&original.target.certificate_digest, peer.clone())
            .map_err(|_| rejected())?;
        tx.commit().await.map_err(database_error)?;
        Ok(())
    }

    /// Rebind only authenticated installed custody. A current head may already
    /// contain the rotation's withdrawal; that does not erase its signed parent.
    pub async fn bootstrap_for_credential_adoption(
        &self,
        peer: &crate::TargetIdentity,
        policy_capsule: &openpc_runtime_agent::RuntimeCapsule,
        original: &TargetDispositionBootstrap,
        retained: &openpc_runtime_agent::target_disposition::RetainedDispositionCustody,
    ) -> Result<TargetDispositionBootstrap> {
        use pc_runtime_types::target_disposition::{
            TargetDispositionAction, TargetDispositionCause, TargetDispositionDependency,
            TargetDispositionOrder, TargetDispositionVerifier,
        };
        let mut current = self.bootstrap_for_activation(peer, policy_capsule).await?;
        if current.source != original.source || retained.source() != &original.source {
            return Err(unavailable());
        }
        let target_key = self
            .target_keys
            .lock()
            .map_err(|_| unavailable())?
            .get(&peer.target_id)
            .cloned()
            .ok_or_else(unavailable)?;
        let old_verifier = TargetDispositionVerifier::from_host_keys(
            original.target.clone(),
            &self.control_signer.verifier().sec1_bytes(),
            &target_key,
        )
        .map_err(|_| unavailable())?;
        let previous = old_verifier
            .verify_delivery(retained.signed_delivery(), &original.source)
            .map_err(|_| unavailable())?;
        old_verifier
            .verify_acknowledgement(retained.signed_acknowledgement(), &previous)
            .map_err(|_| unavailable())?;
        if original.target.principal_id != current.target.principal_id
            || original.target.principal_epoch != current.target.principal_epoch
            || original.target.credential_epoch.checked_add(1)
                != Some(current.target.credential_epoch)
            || original.target.credential_id == current.target.credential_id
        {
            return Err(unavailable());
        }
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        self.context(&mut tx).await?;
        if self.bootstrap_identity(&mut tx, peer).await? != current.target {
            return Err(unavailable());
        }
        let locked: bool = sqlx::query_scalar("select pg_try_advisory_xact_lock_shared(hashtextextended('runtime-target-disposition:'||openpc.current_participant_id()::text||':'||openpc.current_privacy_domain_id()::text||':'||($1::text::uuid)::text,0))")
            .bind(&peer.target_id).fetch_one(&mut *tx).await.map_err(database_error)?;
        if !locked {
            return Err(TARGET_DISPOSITION_BUSY.into());
        }
        let rows = sqlx::query(r#"select a.binding,a.admission_digest,d.signed_delivery,
            p.signed_delivery as predecessor_delivery,k.signed_acknowledgement as predecessor_ack
          from (select * from control.runtime_target_disposition_admission
            where participant_id=openpc.current_participant_id() and privacy_domain_id=openpc.current_privacy_domain_id()
              and runtime_target_id=$1::text::uuid order by revision desc limit 1) a
          join control.runtime_target_disposition_delivery d using(participant_id,privacy_domain_id,runtime_target_id,revision)
          join control.runtime_target_disposition_delivery p on p.participant_id=a.participant_id
            and p.privacy_domain_id=a.privacy_domain_id and p.runtime_target_id=a.runtime_target_id
            and p.revision=$2
          join control.runtime_target_disposition_acknowledgement k on k.participant_id=p.participant_id
            and k.privacy_domain_id=p.privacy_domain_id and k.runtime_target_id=p.runtime_target_id
            and k.delivery_digest=p.delivery_digest"#)
            .bind(&peer.target_id).bind(i64::try_from(previous.claims().revision).map_err(|_| unavailable())?)
            .fetch_all(&mut *tx).await.map_err(database_error)?;
        if rows.len() != 1 {
            return Err(unavailable());
        }
        let row = &rows[0];
        if row
            .try_get::<Vec<u8>, _>("predecessor_delivery")
            .map_err(|_| unavailable())?
            != retained.signed_delivery()
            || row
                .try_get::<Vec<u8>, _>("predecessor_ack")
                .map_err(|_| unavailable())?
                != retained.signed_acknowledgement()
        {
            return Err(unavailable());
        }
        let bytes: Vec<u8> = row.try_get("signed_delivery").map_err(|_| unavailable())?;
        if bytes == retained.signed_delivery() {
            let predecessor: Option<serde_json::Value> = sqlx::query_scalar(
                "select openpc.runtime_discovery_credential_predecessor($1::text::uuid,$2,$3)",
            )
            .bind(&peer.target_id)
            .bind(format!("sha256:{}", peer.certificate_fingerprint.as_str()))
            .bind(serde_json::to_value(&original.source).map_err(|_| unavailable())?)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_error)?;
            if predecessor
                != Some(serde_json::to_value(&original.target).map_err(|_| unavailable())?)
            {
                return Err(unavailable());
            }
        } else {
            let verifier = TargetDispositionVerifier::from_host_keys(
                current.target.clone(),
                &self.control_signer.verifier().sec1_bytes(),
                &target_key,
            )
            .map_err(|_| unavailable())?;
            let head = verifier
                .verify_delivery(&bytes, &original.source)
                .map_err(|_| unavailable())?;
            let binding: serde_json::Value = row.try_get("binding").map_err(|_| unavailable())?;
            let digest: String = row.try_get("admission_digest").map_err(|_| unavailable())?;
            let mut claims = serde_json::to_value(head.claims()).map_err(|_| unavailable())?;
            claims
                .as_object_mut()
                .ok_or_else(unavailable)?
                .remove("committed_admission_digest");
            let allowed_cause = matches!(
                head.claims().cause,
                TargetDispositionCause::Activation {
                    execution_attempt_id: None,
                    ..
                } | TargetDispositionCause::Dependency {
                    owner: TargetDispositionDependency::Platform,
                    ..
                }
            );
            if !(allowed_cause || head.claims().is_workload_credential_withdrawal())
                || head.claims().action != TargetDispositionAction::Withdraw
                || head
                    .compare_previous(Some(&previous))
                    .map_err(|_| unavailable())?
                    != TargetDispositionOrder::Successor
                || claims != binding
                || digest
                    != format!(
                        "sha256:{}",
                        head.claims().committed_admission_digest.as_str()
                    )
            {
                return Err(unavailable());
            }
        }
        tx.commit().await.map_err(database_error)?;
        current.credential_predecessor = Some(original.target.clone());
        Ok(current)
    }
}
