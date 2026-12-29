//! Credential rotation adopts retained denial custody; it never grants serving.
use super::*;

/// Same original capsule/work/journal, never activation replay. The actual
/// completed discovery owner supplies the one-hop predecessor before Fleet
/// signs the current host pointer. Original bootstrap bytes remain immutable.
pub(super) async fn adopt_credential_bootstrap(
    pool: &PgPool,
    config: &Config,
    plane: &RuntimePlane,
    store: &openpc_fleet_controller::target_disposition::TargetDispositionStore,
    peer: &TargetIdentity,
) -> WorkerResult<()> {
    let directory = Path::new("/runtime/target-bootstrap").join(&peer.target_id);
    let fleet_public =
        PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
            .map_err(|_| "credential adoption bootstrap trust unavailable")?
            .verifier()
            .sec1_bytes();
    let (mut prior, old_bytes) =
        openpc_fleet_controller::runtime_target::read_target_bootstrap_with_custody(
            &directory,
            &fleet_public,
        )?;
    if prior.target_runtime_id != peer.target_id
        || prior.participant_id != config.participant_id
        || prior.privacy_domain_id != config.privacy_domain_id
        || prior.authority_signer_id != config.worker_id
    {
        return Err("credential adoption original bootstrap context rejected".into());
    }
    let original = prior
        .target_disposition
        .as_ref()
        .ok_or("credential adoption original disposition unavailable")?;
    if original.target.certificate_digest == peer.certificate_fingerprint {
        return Ok(());
    }
    let retained = retained_target::read_installed(config, &peer.target_id)
        .map_err(|_| "credential adoption original target custody unavailable")?;
    let digest = retained
        .capsule
        .digest()
        .map_err(|_| "credential adoption original capsule rejected")?;
    if digest != prior.capsule_digest {
        return Err("credential adoption original capsule changed".into());
    }
    let verifier = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "credential adoption lineage trust unavailable")?
        .verifier();
    let base = retained
        .manifest
        .data_refresh
        .as_ref()
        .map(|lineage| lineage.verify_historical_base(&verifier, &retained.capsule))
        .transpose()
        .map_err(|_| "credential adoption policy ancestry rejected")?;
    let policy_capsule = base
        .as_ref()
        .map(|(capsule, _)| capsule)
        .unwrap_or(&retained.capsule);
    let current = store
        .bootstrap_for_credential_adoption(
            peer,
            policy_capsule,
            original,
            retained
                .disposition
                .as_ref()
                .ok_or("credential adoption installed acknowledgement unavailable")?,
        )
        .await?;
    if current.source != original.source
        || current.credential_predecessor.as_ref() != Some(&original.target)
    {
        return Err("credential adoption governed predecessor rejected".into());
    }
    let archive = directory.join(format!(
        "bootstrap.{}.json",
        Digest::of(&old_bytes).as_str()
    ));
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "credential adoption source transaction unavailable")?;
    set_context(&mut tx, config).await?;
    record_bootstrap_source_restriction(
        &mut tx,
        &plane.source_custody,
        &prior,
        "prior-bootstrap-binding",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| "credential adoption source custody commit failed")?;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&archive)
    {
        Ok(mut file) => file
            .write_all(&old_bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "credential adoption original custody persistence failed")?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(&archive)
                .map_err(|_| "credential adoption original custody unavailable")?;
            use std::os::unix::fs::MetadataExt;
            if !metadata.is_file() || metadata.mode() & 0o077 != 0 {
                return Err("credential adoption original custody permissions rejected".into());
            }
            if fs::read(&archive).map_err(|_| "credential adoption original custody unavailable")?
                != old_bytes
            {
                return Err("credential adoption original custody conflict".into());
            }
            fs::File::open(&archive)
                .and_then(|file| file.sync_all())
                .map_err(|_| "credential adoption original custody persistence failed")?;
        }
        Err(_) => return Err("credential adoption original custody unavailable".into()),
    }
    fs::File::open(&directory)
        .and_then(|file| file.sync_all())
        .map_err(|_| "credential adoption custody directory sync failed")?;
    if fs::read(directory.join("bootstrap.json"))
        .map_err(|_| "credential adoption pointer unavailable")?
        != old_bytes
    {
        return Err("credential adoption pointer changed".into());
    }
    prior.target_disposition = Some(current);
    write_target_bootstrap(&directory, prior, config.fleet_key)?;
    Ok(())
}

/// Closed safe categories; raw owner errors and signed payloads stay private.
pub(super) fn diagnostic(error: &str) -> &'static str {
    match error {
        "credential adoption original target custody unavailable" => {
            "credential_adoption_retained_custody"
        }
        "credential adoption original capsule changed" => "credential_adoption_capsule_changed",
        "credential adoption policy ancestry rejected" => "credential_adoption_policy_ancestry",
        "credential adoption installed acknowledgement unavailable" => {
            "credential_adoption_ack_missing"
        }
        "credential adoption governed predecessor rejected" => "credential_adoption_predecessor",
        "credential adoption pointer changed" => "credential_adoption_pointer_changed",
        _ => "credential_adoption_owner_or_persistence",
    }
}

/// Credential renewal is independent of whether a Platform replacement exists.
/// A bootstrap pointer is not completion; retry observation until the actual
/// current-credential delivery and native acknowledgement are established.
#[derive(Default)]
pub(super) struct Renewal {
    next: Option<tokio::time::Instant>,
    completed: Option<Digest>,
    failure: Option<&'static str>,
    pending: Option<openpc_fleet_controller::target_disposition::CredentialServingContinuation>,
}
impl Renewal {
    pub(super) async fn tick(&mut self, pool: &PgPool, config: &Config, plane: &RuntimePlane) {
        let now = tokio::time::Instant::now();
        if self.next.is_some_and(|next| now < next) {
            return;
        }
        self.next = Some(now + Duration::from_secs(2));
        let result = self.reconcile(pool, config, plane).await;
        match result {
            Ok(()) => self.failure = None,
            Err(error) => {
                let stage = if error == "credential serving admission has no durable delivery" {
                    "unsigned_admission"
                } else if error
                    == openpc_fleet_controller::target_disposition::TARGET_DISPOSITION_BUSY
                {
                    "owner_busy"
                } else {
                    diagnostic(&error)
                };
                if self.failure != Some(stage) {
                    eprintln!(
                        "{}",
                        serde_json::json!({"event":"runtime_credential_serving_pending","stage":stage})
                    );
                    self.failure = Some(stage);
                }
            }
        }
    }
    async fn reconcile(
        &mut self,
        pool: &PgPool,
        config: &Config,
        plane: &RuntimePlane,
    ) -> WorkerResult<()> {
        let Some(store) = &plane.disposition else {
            return Ok(());
        };
        let pem = fs::read(&plane.config.target_client_certificate)
            .map_err(|_| "credential adoption certificate unavailable")?;
        let peer = runtime_tls::target_identity_from_pem(&pem)
            .map_err(|_| "credential adoption certificate rejected")?;
        if self.completed.as_ref() == Some(&peer.certificate_fingerprint) {
            return Ok(());
        }
        let public =
            PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
                .map_err(|_| "credential transport bootstrap trust unavailable")?
                .verifier()
                .sec1_bytes();
        let installed = openpc_fleet_controller::runtime_target::read_target_bootstrap(
            &Path::new("/runtime/target-bootstrap").join(&peer.target_id),
            &public,
        )?;
        store
            .rebind_installed_transport(
                &plane.fleet,
                &peer,
                installed
                    .target_disposition
                    .as_ref()
                    .ok_or("credential transport binding unavailable")?,
            )
            .await?;
        adopt_credential_bootstrap(pool, config, plane, store, &peer).await?;
        let public =
            PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
                .map_err(|_| "credential adoption bootstrap trust unavailable")?
                .verifier()
                .sec1_bytes();
        let manifest = openpc_fleet_controller::runtime_target::read_target_bootstrap(
            &Path::new("/runtime/target-bootstrap").join(&peer.target_id),
            &public,
        )?;
        let binding = manifest
            .target_disposition
            .as_ref()
            .ok_or("credential adoption disposition unavailable")?;
        if store
            .reconcile_credential_serving(&peer, binding, &mut self.pending)
            .await?
        {
            self.completed = Some(peer.certificate_fingerprint);
        }
        Ok(())
    }
}
